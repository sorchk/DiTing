-- 迁移 0001：认证与审计表（设计文档 §6.1）。
--
-- 本文件内容照抄设计文档 §6.1 的 DDL。已发布的迁移不得修改，
-- 后续结构调整一律新增迁移文件，否则迁移器会因校验和不一致而报错。
-- 显式指定 public：扩展对象必须落在固定 schema，
-- 否则在 search_path 被改写时会落到别的 schema 里。
--
-- 幂等性：建表与建索引一律写成 CREATE ... IF NOT EXISTS，
-- 表内联约束（UNIQUE / CHECK / 外键）随建表语句一次性生效，天然幂等。
-- 这样 docs/db 下的升级脚本被手工执行后，迁移器再重放本迁移也不会报
-- "relation already exists"，最终由迁移器补记 schema_migrations。
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
-- vector 扩展在 M2 迁移启用，M1 不建（届时同样使用 WITH SCHEMA public）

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
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,  -- admin 重置密码后置 TRUE（D17 / C9）
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,         -- SHA-256(cookie 明文)
    auth_level TEXT NOT NULL,                -- password | password+otp | password+passkey | passkey | recovery
    ip INET,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id) WHERE revoked_at IS NULL;

-- 二次因子与 WebAuthn 的短期挑战（go-passkeys 只做验证，challenge 由本服务签发并存储）
CREATE TABLE IF NOT EXISTS auth_challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,  -- usernameless Passkey 登录时为 NULL
    kind TEXT NOT NULL,                       -- login_otp | login_passkey | login_recovery
                                              -- | passkey_register | passkey_delete | passkey_reauth
    challenge BYTEA,                          -- WebAuthn challenge；非 WebAuthn 流程为 NULL
    state JSONB NOT NULL DEFAULT '{}'::jsonb, -- 例如待删除的 passkey id
    ip INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS user_passkeys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    user_handle BYTEA NOT NULL,               -- = users.id 的 16 字节；discoverable 登录时由断言返回
    public_key BYTEA NOT NULL,
    algorithm INTEGER NOT NULL,
    aaguid TEXT,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT[],
    name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user_handle ON user_passkeys(user_handle);

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,                  -- SHA-256
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    used_at TIMESTAMPTZ,
    UNIQUE (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS mcp_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    token_prefix TEXT NOT NULL,               -- 明文前 8 位，仅用于界面识别
    token_hash TEXT NOT NULL UNIQUE,          -- SHA-256(明文)
    created_by UUID NOT NULL REFERENCES users(id),
    expires_at TIMESTAMPTZ,                   -- NULL = 长期有效
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    mcp_token_id UUID REFERENCES mcp_tokens(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_time ON audit_logs(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_token_time ON audit_logs(mcp_token_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(created_at DESC);
