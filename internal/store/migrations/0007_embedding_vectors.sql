-- 迁移 0007：向量列与维度元数据（设计文档 §6.6，任务 M2-01）。
--
-- 背景：M1 刻意不建向量列（§6.6 明确「向量三列不在 M1 建表，由 M2 迁移按
-- EMBEDDING_DIM 创建」），把模型与维度的决定推迟到 M2。本迁移补上这三列、
-- 维度记录与 HNSW 索引，语义检索（M2-03）与向量回填（M2-02）都以它为前提。
--
-- 维度为什么写死 1024：
--   - 迁移是内嵌的静态 SQL（internal/store/migrate.go 用 embed.FS），
--     执行时没有变量渲染通道，因此维度只能落在文件里；
--   - 本部署使用 bge-m3，维度 1024（与 .env 的 EMBEDDING_DIM=1024 一致）；
--   - 换维度必须走 M2-09 的重建操作（drop 索引 → alter 类型 → 清空 embedded_at
--     → 全量重排），不能直接改这里 —— 已应用的迁移校验和不可变（C8 / §6.6）。
--
-- 索引为什么建在空列上：
--   新增列的初始值全部为 NULL，HNSW 只索引非 NULL 向量，因此本迁移里的索引
--   构建几乎瞬时；真正的索引膨胀发生在向量回填（diting embedding backfill）
--   与后续增量写入阶段。这也是把建索引放进迁移（而非回填之后）安全的理由。
--
-- 幂等性：加列与建索引一律写成 IF NOT EXISTS，与 docs/db 下的升级脚本
-- （手工执行）可以共存。
--
-- 注意：迁移器在单个事务内执行整个迁移文件，因此这里不能用
-- CREATE INDEX CONCURRENTLY（事务内不支持）。

-- §6.6 向量列
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS embedding vector(1024);
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS embedding_model TEXT;
ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS embedded_at TIMESTAMPTZ;

-- 维度与模型的口径记录：启动时用它与 EMBEDDING_DIM / EMBEDDING_MODEL 比对，
-- 不一致就拒绝启动并提示走 M2-09 的重建操作（§6.6「启动时校验维度一致」）。
CREATE TABLE IF NOT EXISTS embedding_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO embedding_meta (key, value)
VALUES ('dim', '1024'), ('model', '')
ON CONFLICT (key) DO NOTHING;

-- HNSW 索引（余弦距离，m=16 / ef_construction=64，与 §6.6 一致）。
CREATE INDEX IF NOT EXISTS idx_vuln_embedding
    ON vulnerabilities USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- 回填进度查询用：按「已嵌入/未嵌入」快速计数，避免每次全表扫超大向量列。
CREATE INDEX IF NOT EXISTS idx_vuln_embedded_at
    ON vulnerabilities (embedded_at) WHERE embedded_at IS NULL;
