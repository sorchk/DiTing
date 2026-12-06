SET search_path = public;

-- 数据库升级脚本：v0.4.0 向量列与维度元数据
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0007_embedding_vectors.sql 的 DDL 保持一致：
-- 两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
--
-- 设计依据：设计文档 §6.6「向量列与维度（M2 迁移）」与 §14 M2-01。
--   - M1 刻意不建向量三列，把模型与维度的决定推迟到 M2；
--   - 本脚本补上 embedding / embedding_model / embedded_at、维度记录表
--     embedding_meta 与 HNSW 索引 idx_vuln_embedding；
--   - 语义检索（M2-03）与向量回填（M2-02）都以本脚本为前提。
--
-- 维度为什么写死 1024：
--   - 迁移是内嵌的静态 SQL（internal/store/migrate.go 用 embed.FS），
--     执行时没有变量渲染通道，因此维度只能落在文件里；
--   - 本部署使用 bge-m3，维度 1024（与 .env 的 EMBEDDING_DIM=1024 一致）；
--   - 换维度必须走 M2-09 的重建操作（drop 索引 → alter 类型 → 清空 embedded_at
--     → 全量重排），不能直接改这里 —— 已应用的迁移校验和不可变（C8 / §6.6）。
--
-- 索引为什么建在空列上：
--   新增列的初始值全部为 NULL，HNSW 只索引非 NULL 向量，因此建索引几乎瞬时；
--   真正的索引膨胀发生在向量回填与后续增量写入阶段。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-05-v0.4.0-embedding-vectors.sql
--
-- 幂等性：加列与建索引一律写成 IF NOT EXISTS，本脚本可重复执行。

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
