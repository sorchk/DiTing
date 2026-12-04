package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// migrationFS 内嵌顺序 SQL 迁移文件。
//
// embed 指令不能用 `..` 跨越目录，因此迁移文件统一放在本包内的 migrations/ 下，
// 仓库顶层不再保留 migrations/ 目录。
//
//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationsDir 是 embed FS 中迁移文件所在的目录。
const migrationsDir = "migrations"

// schemaMigrationsDDL 是迁移记录表的定义。
const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    checksum TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)`

// migration 是一个待执行的迁移。
type migration struct {
	// version 是文件名去掉 .sql 后的部分，例如 `0001_auth`。
	version string
	// body 是 SQL 文件的原始内容。
	body []byte
}

// Migrate 应用所有尚未应用的迁移。
//
// 迁移按版本升序逐个执行，每个迁移在独立事务中完成：SQL 执行成功后才写入
// 迁移记录并提交；任何一步失败都回滚并返回错误。
//
// 已应用的迁移如果其 SQL 文件被改动过（校验和不一致），Migrate 会返回错误，
// 以免同一版本在不同实例上产生不同的库结构。
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := MigrateWithCount(ctx, pool)
	return err
}

// MigrateWithCount 应用所有尚未应用的迁移，并返回本次实际应用的迁移个数。
//
// 重复调用是安全的：已应用的迁移会被跳过，个数为 0。
func MigrateWithCount(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	migrations, err := loadMigrations()
	if err != nil {
		return 0, err
	}

	// 全程使用同一条连接：迁移期间不释放连接，也不从池中再取连接，
	// 避免嵌套取连接导致池耗尽或死锁。
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, fmt.Errorf("获取数据库连接失败：%w", err)
	}
	defer conn.Release()

	if _, err := conn.Exec(ctx, schemaMigrationsDDL); err != nil {
		return 0, fmt.Errorf("创建 schema_migrations 表失败：%w", err)
	}

	applied, err := appliedMigrations(ctx, conn)
	if err != nil {
		return 0, err
	}

	count := 0
	for _, m := range migrations {
		sum := checksum(m.body)
		if prev, ok := applied[m.version]; ok {
			if prev != sum {
				return count, fmt.Errorf("迁移 %s 的 checksum 不一致：已记录 %s，当前文件 %s；已应用的迁移不得修改，请新增迁移", m.version, prev, sum)
			}
			continue
		}
		if err := applyMigration(ctx, conn, m, sum); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
}

// loadMigrations 读取内嵌的迁移文件，按版本升序返回。
func loadMigrations() ([]migration, error) {
	entries, err := fs.ReadDir(migrationFS, migrationsDir)
	if err != nil {
		return nil, fmt.Errorf("读取内嵌迁移目录失败：%w", err)
	}

	migrations := make([]migration, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		body, err := fs.ReadFile(migrationFS, migrationsDir+"/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("读取迁移文件 %s 失败：%w", entry.Name(), err)
		}
		migrations = append(migrations, migration{
			version: strings.TrimSuffix(entry.Name(), ".sql"),
			body:    body,
		})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

// appliedMigrations 读取已应用的迁移记录：版本 → 校验和。
func appliedMigrations(ctx context.Context, conn *pgxpool.Conn) (map[string]string, error) {
	rows, err := conn.Query(ctx, `SELECT version, checksum FROM schema_migrations`)
	if err != nil {
		return nil, fmt.Errorf("读取 schema_migrations 失败：%w", err)
	}
	defer rows.Close()

	applied := map[string]string{}
	for rows.Next() {
		var version, sum string
		if err := rows.Scan(&version, &sum); err != nil {
			return nil, fmt.Errorf("读取 schema_migrations 记录失败：%w", err)
		}
		applied[version] = sum
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 schema_migrations 记录失败：%w", err)
	}
	return applied, nil
}

// applyMigration 在单个事务中执行一个迁移并写入迁移记录。
func applyMigration(ctx context.Context, conn *pgxpool.Conn, m migration, sum string) error {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开始迁移 %s 的事务失败：%w", m.version, err)
	}
	// Commit 成功后 Rollback 返回 ErrTxClosed，此处忽略即可。
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, string(m.body)); err != nil {
		return fmt.Errorf("执行迁移 %s 失败：%w", m.version, err)
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)`,
		m.version, sum); err != nil {
		return fmt.Errorf("写入迁移记录 %s 失败：%w", m.version, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交迁移 %s 失败：%w", m.version, err)
	}
	return nil
}

// checksum 计算迁移文件内容的 SHA-256 十六进制值。
func checksum(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}
