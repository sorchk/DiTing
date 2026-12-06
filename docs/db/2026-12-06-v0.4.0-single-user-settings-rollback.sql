SET search_path = public;

-- 回滚脚本：v0.4.0 单用户模式 → v0.3.x 多用户模式
--
-- 依据：AGENTS.md §4「数据库表结构……变更都要在 docs/db 目录生成升级用 sql 文件」。
--
-- 用途：把单用户模式（system_settings 通用 KV）回退成多用户模式（users 表）。
-- 适用场景：单用户改造上线后发现不可用，需要退回上一版本二进制。
--
-- 【重要】只能还原**一个**用户：单用户模式本来就只有一套凭据，
-- 多用户模式也只能还原出一个 admin，账号名固定为 "DiTing"。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-06-v0.4.0-single-user-settings-rollback.sql
--
-- 前置条件：
--   - system_settings 里存在 auth.password_hash（否则没有凭据可还原）；
--   - 执行前已停止服务（否则旧二进制会继续往 users 表写数据）。
--
-- 执行后需要做的事：
--   - 把重建出来的 users 表的 username 改成目标账号名（如需要多用户，再手工插入）；
--   - 0010 已删除的列（sessions.user_id / auth_challenges.user_id / mcp_tokens.created_by /
--     export_templates.created_by / system_settings.updated_by / audit_logs.user_id）
--     需要手工加回才能让 v0.3.x 的旧二进制正常读写，脚本里已一并加回。

-- 1) 重建 users 表（DDL 与 internal/store/migrations/0001_auth.sql 保持一致）。
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username TEXT UNIQUE NOT NULL,
    display_name TEXT,
    email TEXT,
    password_hash TEXT NOT NULL,             -- Argon2id
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('admin', 'user')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    otp_secret_encrypted BYTEA,              -- AES-GCM
    otp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    otp_confirmed_at TIMESTAMPTZ,
    failed_login_attempts INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2) 还原被 0010 删除的用户外键列。
ALTER TABLE sessions          ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE auth_challenges   ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE mcp_tokens        ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES users(id);
ALTER TABLE export_templates  ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE system_settings   ADD COLUMN IF NOT EXISTS updated_by UUID REFERENCES users(id) ON DELETE SET NULL;
ALTER TABLE audit_logs        ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES users(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id) WHERE revoked_at IS NULL;

-- 3) 把 auth.* 键还原成一行用户。
DO $$
DECLARE
    v_id UUID := gen_random_uuid();
    v_username TEXT := 'DiTing';
BEGIN
    IF NOT EXISTS (SELECT 1 FROM system_settings
                   WHERE key = 'auth.password_hash' AND value IS NOT NULL AND value <> 'null'::jsonb) THEN
        RAISE EXCEPTION 'system_settings 里没有 auth.password_hash，无法还原用户';
    END IF;

    INSERT INTO users (
        id, username, display_name, password_hash, role, is_active,
        otp_secret_encrypted, otp_enabled, otp_confirmed_at,
        failed_login_attempts, locked_until, must_change_password, last_login_at
    )
    SELECT
        v_id,
        v_username,
        COALESCE(NULLIF(s.value #>> '{}', ''), 'DiTing'),
        s.value #>> '{}',
        'admin',
        TRUE,
        -- auth.otp_secret 存的是 settings 的加密信封 {"enc":true,"data":"..."}，
        -- 还原成 bytea（去掉 JSON 引号）。
        CASE WHEN o.value IS NULL OR o.value = 'null'::jsonb THEN NULL
             ELSE convert_from(decode((o.value #>> '{data}'), 'base64'), 'UTF8')::bytea END,
        COALESCE((e.value)::boolean, FALSE),
        CASE WHEN c.value IS NULL OR c.value = 'null'::jsonb THEN NULL
             ELSE (c.value #>> '{}')::timestamptz END,
        COALESCE((f.value)::int, 0),
        CASE WHEN l.value IS NULL OR l.value = 'null'::jsonb OR l.value #>> '{}' = '' THEN NULL
             ELSE (l.value #>> '{}')::timestamptz END,
        COALESCE((m.value)::boolean, FALSE),
        CASE WHEN la.value IS NULL OR la.value = 'null'::jsonb THEN NULL
             ELSE (la.value #>> '{}')::timestamptz END
    FROM system_settings s
    LEFT JOIN system_settings o ON o.key = 'auth.otp_secret'
    LEFT JOIN system_settings e ON e.key = 'auth.otp_enabled'
    LEFT JOIN system_settings c ON c.key = 'auth.otp_confirmed_at'
    LEFT JOIN system_settings f ON f.key = 'auth.failed_login_attempts'
    LEFT JOIN system_settings l ON l.key = 'auth.locked_until'
    LEFT JOIN system_settings m ON m.key = 'auth.must_change_password'
    LEFT JOIN system_settings la ON la.key = 'auth.last_login_at'
    WHERE s.key = 'auth.password_hash';

    -- 4) 还原 Passkey 列表（auth.passkeys 是 JSON 数组）。
    INSERT INTO user_passkeys (
        id, user_id, credential_id, user_handle, public_key, algorithm,
        aaguid, sign_count, transports, name, created_at, last_used_at
    )
    SELECT
        COALESCE((p->>'id')::uuid, gen_random_uuid()),
        v_id,
        convert_from(decode(p->>'credential_id', 'base64'), 'UTF8'),
        convert_from(decode(p->>'user_handle', 'base64'), 'UTF8'),
        convert_from(decode(p->>'public_key', 'base64'), 'UTF8'),
        COALESCE((p->>'algorithm')::int, -7),
        p->>'aaguid',
        COALESCE((p->>'sign_count')::bigint, 0),
        ARRAY(SELECT jsonb_array_elements_text(COALESCE(p->'transports', '[]'::jsonb))),
        p->>'name',
        COALESCE((p->>'created_at')::timestamptz, NOW()),
        CASE WHEN p->'last_used_at' IS NULL OR p->'last_used_at' = 'null'::jsonb THEN NULL
             ELSE (p->>'last_used_at')::timestamptz END
    FROM system_settings ps,
         LATERAL jsonb_array_elements(COALESCE(ps.value, '[]'::jsonb)) AS p
    WHERE ps.key = 'auth.passkeys'
      AND ps.value IS NOT NULL
      AND ps.value <> 'null'::jsonb;

    -- 5) 还原恢复码（auth.recovery_codes 是 JSON 数组）。
    INSERT INTO user_recovery_codes (user_id, code_hash, created_at, used_at)
    SELECT
        v_id,
        r->>'code_hash',
        COALESCE((r->>'created_at')::timestamptz, NOW()),
        CASE WHEN r->'used_at' IS NULL OR r->'used_at' = 'null'::jsonb THEN NULL
             ELSE (r->>'used_at')::timestamptz END
    FROM system_settings rs,
         LATERAL jsonb_array_elements(COALESCE(rs.value, '[]'::jsonb)) AS r
    WHERE rs.key = 'auth.recovery_codes'
      AND rs.value IS NOT NULL
      AND rs.value <> 'null'::jsonb';

    -- 6) 把已有的会话与审计记录挂回这个用户。
    UPDATE sessions SET user_id = v_id WHERE user_id IS NULL;
    UPDATE auth_challenges SET user_id = v_id WHERE user_id IS NULL;
    UPDATE mcp_tokens SET created_by = v_id WHERE created_by IS NULL;
    UPDATE export_templates SET created_by = v_id WHERE created_by IS NULL;
    UPDATE audit_logs SET user_id = v_id WHERE user_id IS NULL;
END $$;

-- 7) 删掉单用户模式的专用列（0009 加的 7 列 + auth.* 键）。
ALTER TABLE system_settings DROP COLUMN IF EXISTS name;
ALTER TABLE system_settings DROP COLUMN IF EXISTS value_type;
ALTER TABLE system_settings DROP COLUMN IF EXISTS default_value;
ALTER TABLE system_settings DROP COLUMN IF EXISTS description;
ALTER TABLE system_settings DROP COLUMN IF EXISTS group_name;
ALTER TABLE system_settings DROP COLUMN IF EXISTS is_readonly;
ALTER TABLE system_settings DROP COLUMN IF EXISTS sort_order;
DROP INDEX IF EXISTS idx_system_settings_group;
ALTER TABLE audit_logs DROP COLUMN IF EXISTS username;
DROP INDEX IF EXISTS idx_audit_logs_username_time;

DELETE FROM system_settings WHERE key LIKE 'auth.%';
