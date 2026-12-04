SET search_path = public;

-- 数据库升级脚本：v0.1.0 ETL 状态 / 向量队列 / 系统设置 / 导出模板
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0003_etl_settings.sql 的 DDL 保持一致：
-- 两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
-- 依据：设计文档 §6.3（sync_state / sync_runs / embedding_jobs）、
--        §6.7（export_templates）、§6.8（system_settings）。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-04-v0.1.0-etl-settings.sql
--
-- 说明：
--   - 首行的 SET search_path = public 显式指定目标 schema：
--     应用表必须落在 public，避免 search_path 被改写时落错位置。
--   - 本脚本可重复执行：建表/建索引均写成 CREATE ... IF NOT EXISTS。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 前置依赖：users 表（迁移 0001）、vulnerabilities 表（迁移 0002），
--     请先执行 2026-12-04-v0.1.0-init-schema.sql 与
--     2026-12-04-v0.1.0-vulnerabilities.sql。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。
--   - embedding_jobs 只建队列表，不建向量列；embedding / embedding_model / embedded_at
--     由 M2 迁移按 EMBEDDING_DIM 创建（设计文档 §6.6）。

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
