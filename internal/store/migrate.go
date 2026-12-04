package store

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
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

// migrationLockKey 是迁移用的 PostgreSQL 会话级 advisory lock 键。
//
// 固定取值（"diting" 六个字符的 ASCII 十六进制，即 d=0x64 i=0x69 t=0x74
// i=0x69 n=0x6e g=0x67），保证同一实例上多个进程/多个副本
// 之间的迁移互斥：并发执行时后到者会等待，而不是撞上“relation already exists”。
const migrationLockKey int64 = 0x646974696e67

// migrationNamePattern 规定迁移文件名必须是 NNNN_名称.sql：
// 4 位零填充数字 + 下划线 + 名称。零填充保证字典序与版本序一致。
var migrationNamePattern = regexp.MustCompile(`^([0-9]{4})_([a-z0-9_]+)\.sql$`)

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

	// 迁移互斥锁：与加锁在同一连接上，结束时用同一连接解锁。
	if err := lockMigrations(ctx, conn); err != nil {
		return 0, err
	}
	defer unlockMigrations(conn)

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

// lockMigrations 在指定连接上取得迁移互斥锁。
//
// 锁是会话级的，因此必须在同一条连接上加锁与解锁（见 unlockMigrations）。
func lockMigrations(ctx context.Context, conn *pgxpool.Conn) error {
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("获取迁移锁失败：%w", err)
	}
	return nil
}

// unlockMigrations 释放迁移互斥锁。
//
// 解锁失败时（连接已断等）把连接从池中摘除并关闭，避免残留的会话锁
// 一直占着池中的连接、让后续迁移永久阻塞。
func unlockMigrations(conn *pgxpool.Conn) {
	ctx := context.Background()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_unlock($1)`, migrationLockKey); err != nil {
		// Hijack 之后 conn.Release() 不再归还连接，这里负责关闭它。
		if raw := conn.Hijack(); raw != nil {
			_ = raw.Close(ctx)
		}
	}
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
		version, err := parseMigrationName(entry.Name())
		if err != nil {
			return nil, err
		}
		body, err := fs.ReadFile(migrationFS, migrationsDir+"/"+entry.Name())
		if err != nil {
			return nil, fmt.Errorf("读取迁移文件 %s 失败：%w", entry.Name(), err)
		}
		migrations = append(migrations, migration{version: version, body: body})
	}

	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].version < migrations[j].version
	})
	return migrations, nil
}

// parseMigrationName 校验迁移文件名并返回版本号。
//
// 文件名必须是 NNNN_名称.sql：4 位零填充数字 + 下划线 + 名称。
// 要求零填充是为了让文件名的字典序与版本先后一致——
// 若允许 `1_x.sql` 与 `10_x.sql` 混用，字典序会把 10 排在 1 前面。
func parseMigrationName(name string) (string, error) {
	m := migrationNamePattern.FindStringSubmatch(name)
	if m == nil {
		return "", fmt.Errorf("迁移文件名非法：%q（要求形如 NNNN_名称.sql：4 位零填充数字 + 下划线 + 名称）", name)
	}
	return m[1] + "_" + m[2], nil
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
