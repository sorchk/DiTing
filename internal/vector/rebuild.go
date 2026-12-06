package vector

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrDimensionMismatch 表示运行时配置的维度与库中记录的维度不一致。
var ErrDimensionMismatch = errors.New("vector: 向量维度与库中记录不一致")

// dimensionPattern 用于安全地拼进 DDL 的维度白名单校验。
//
// 维度要出现在 `vector(N)` 里，Postgres 不支持对 DDL 用参数占位符，
// 因此必须先严格校验成纯数字再拼接——这是唯一的注入面。
var dimensionPattern = regexp.MustCompile(`^[0-9]{1,5}$`)

// CurrentDim 读取库里记录的向量维度（embedding_meta.dim）。
//
// 记录不存在时返回 0 与 nil：说明 0007 迁移尚未执行（或被人手工删了记录），
// 调用方据此决定是拒绝启动还是提示重建。
func CurrentDim(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	if pool == nil {
		return 0, errors.New("vector: 未配置数据库连接池")
	}
	var raw string
	err := pool.QueryRow(ctx, `SELECT value FROM embedding_meta WHERE key = 'dim'`).Scan(&raw)
	if err != nil {
		if isNoRows(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("vector: 读取向量维度失败: %w", err)
	}
	dim, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("vector: 库中记录的维度不是整数（%q）", raw)
	}
	return dim, nil
}

// SetModel 更新 embedding_meta 里记录的模型名（回填时写一次，运维页展示用）。
func SetModel(ctx context.Context, pool *pgxpool.Pool, model string) error {
	if pool == nil {
		return errors.New("vector: 未配置数据库连接池")
	}
	_, err := pool.Exec(ctx, `
		INSERT INTO embedding_meta (key, value, updated_at) VALUES ('model', $1, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`, model)
	if err != nil {
		return fmt.Errorf("vector: 写入模型记录失败: %w", err)
	}
	return nil
}

// RebuildOptions 是换维度重建的参数。
type RebuildOptions struct {
	// Dim 是新的向量维度（必须与运行时 EMBEDDING_DIM 一致）。
	Dim int
	// Model 是新的向量模型名（可空，仅用于记录）。
	Model string
	// Logf 输出进度日志；为空时丢弃。
	Logf func(format string, args ...any)
}

// Rebuild 执行「换维度重建」（设计文档 C8 / M2-09）：
//
//	drop 索引 → alter 列类型 → 清空 embedded_at/embedding → 重建索引 → 重置任务队列
//
// 为什么必须这样而不是直接 alter：HNSW 索引的维度绑死在列类型上，
// 先 alter 类型会因为索引依赖而失败；而不清空存量向量的话，
// 新旧维度向量混在一列里会让余弦距离彻底失去意义（不是「差一点」而是「全错」）。
//
// 期间语义检索必须降级：调用方在重建完成后才应放行检索（degraded_reason=embedding_rebuilding）。
func Rebuild(ctx context.Context, pool *pgxpool.Pool, opts RebuildOptions) error {
	if pool == nil {
		return errors.New("vector: 未配置数据库连接池")
	}
	if !dimensionPattern.MatchString(strconv.Itoa(opts.Dim)) {
		return fmt.Errorf("vector: 维度非法（%d）", opts.Dim)
	}
	logf := opts.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}

	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("vector: 获取数据库连接失败: %w", err)
	}
	defer conn.Release()

	// 重建全程用会话级 advisory lock 串行化：两个重建同时跑会互相把索引删掉。
	const lockKey = 0x766563746f72 // "vector"
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		return fmt.Errorf("vector: 获取重建锁失败: %w", err)
	}
	defer func() {
		_, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey)
	}()

	// ALTER TYPE 与 CREATE INDEX 都不能在事务里安全回滚（建索引尤其耗时），
	// 因此按语句逐步执行；中断后重新执行是幂等的（每一步都先探测当前状态）。
	logf("重建：删除旧索引")
	if _, err := conn.Exec(ctx, `DROP INDEX IF EXISTS idx_vuln_embedding`); err != nil {
		return fmt.Errorf("vector: 删除旧索引失败: %w", err)
	}

	logf("重建：清空存量向量")
	if _, err := conn.Exec(ctx, `
		UPDATE vulnerabilities
		   SET embedding = NULL, embedding_model = NULL, embedded_at = NULL`); err != nil {
		return fmt.Errorf("vector: 清空存量向量失败: %w", err)
	}

	logf("重建：变更列类型为 vector(%d)", opts.Dim)
	if _, err := conn.Exec(ctx, fmt.Sprintf(
		`ALTER TABLE vulnerabilities ALTER COLUMN embedding TYPE vector(%d)`, opts.Dim)); err != nil {
		return fmt.Errorf("vector: 变更列类型失败: %w", err)
	}

	logf("重建：创建新索引")
	if _, err := conn.Exec(ctx, fmt.Sprintf(`
		CREATE INDEX IF NOT EXISTS idx_vuln_embedding
		    ON vulnerabilities USING hnsw (embedding vector_cosine_ops)
		    WITH (m = 16, ef_construction = 64)`)); err != nil {
		return fmt.Errorf("vector: 创建新索引失败: %w", err)
	}

	logf("重建：重置任务队列")
	if _, err := conn.Exec(ctx, `
		INSERT INTO embedding_jobs (vulnerability_id, status, attempts, updated_at)
		SELECT id, 'pending', 0, NOW() FROM vulnerabilities
		ON CONFLICT (vulnerability_id) DO UPDATE
		    SET status='pending', attempts=0, last_error=NULL, available_at=NULL, updated_at=NOW()`); err != nil {
		return fmt.Errorf("vector: 重置任务队列失败: %w", err)
	}

	logf("重建：写入维度记录")
	if _, err := conn.Exec(ctx, `
		INSERT INTO embedding_meta (key, value, updated_at) VALUES ('dim', $1, NOW())
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
		strconv.Itoa(opts.Dim)); err != nil {
		return fmt.Errorf("vector: 写入维度记录失败: %w", err)
	}
	if opts.Model != "" {
		if err := SetModel(ctx, pool, opts.Model); err != nil {
			return err
		}
	}
	return nil
}

// isNoRows 判断错误是否是「没有行」。
//
// 不直接依赖 pgx.ErrNoRows 的比较语义：这里只关心「读不到」这一件事，
// 用 errors.Is 判断即可，避免在 vector 包里引入对 pgx 错误值的强依赖。
func isNoRows(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no rows")
}
