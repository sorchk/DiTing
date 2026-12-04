-- 迁移 0003：ETL 状态、向量队列、系统设置与导出模板（设计文档 §6.3 / §6.7 / §6.8）。
--
-- 本文件内容照抄设计文档的 DDL。已发布的迁移不得修改，
-- 后续结构调整一律新增迁移文件，否则迁移器会因校验和不一致而报错。
--
-- 依赖：
--   - users 表（迁移 0001）——system_settings.updated_by / export_templates.created_by；
--   - vulnerabilities 表（迁移 0002）——embedding_jobs.vulnerability_id。
--
-- 幂等性：建表与建索引一律写成 CREATE ... IF NOT EXISTS，
-- 与 docs/db 下的升级脚本（手工执行）可以共存。

-- §6.3 ETL 状态与向量队列
CREATE TABLE IF NOT EXISTS sync_state (
    source TEXT PRIMARY KEY,
    cursor JSONB NOT NULL DEFAULT '{}'::jsonb,  -- 增量游标：etag / last_modified / 分页 token
    last_started_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_status TEXT,                           -- ok | failed | skipped
    last_error TEXT,
    records_total BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sync_runs (
    id BIGSERIAL PRIMARY KEY,
    source TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    status TEXT NOT NULL,                       -- running | ok | failed
    fetched INT NOT NULL DEFAULT 0,
    upserted INT NOT NULL DEFAULT 0,
    failed INT NOT NULL DEFAULT 0,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_sync_runs_source_time ON sync_runs(source, started_at DESC);

CREATE TABLE IF NOT EXISTS embedding_jobs (
    id BIGSERIAL PRIMARY KEY,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','processing','done','failed')),
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (vulnerability_id)                   -- 同一漏洞只保留一个待办任务
);
CREATE INDEX IF NOT EXISTS idx_embedding_jobs_pending ON embedding_jobs(status, id) WHERE status = 'pending';

-- §6.7 导出模板（M3）
CREATE TABLE IF NOT EXISTS export_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    format TEXT NOT NULL CHECK (format IN ('csv','xlsx')),
    field_mapping JSONB NOT NULL,             -- 目标列名 → 源字段路径
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- §6.8 系统设置（D16 / D18 / D20）
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,                  -- 见设计文档 §6.8 的 key 清单
    value JSONB NOT NULL,                  -- is_secret = TRUE 时为 AES-GCM 密文（base64），密钥复用 OTP_ENCRYPTION_KEY
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
