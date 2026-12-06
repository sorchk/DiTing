SET search_path = public;

-- 0009_single_user_settings.sql
-- 单用户模式 + system_settings 通用 KV 化（扩容阶段）。
--
-- 为什么是 0009 而不是计划里写的 0006：
--   仓库里 0006/0007/0008 已被「检索覆盖索引 / 向量列 / 向量退避」占用，
--   迁移号不能重复，因此本迁移顺延为 0009，破坏性清理顺延为 0010。
--
-- 本迁移只做加法：不删列、不删表，旧版二进制仍可在迁移后的库上正常运行。
-- 破坏性清理见 0010_drop_users.sql。
--
-- 迁移器在单个事务内执行整个迁移文件，因此不能用 CONCURRENTLY。

-- 1) system_settings 扩列：名称、类型、默认值、说明、分组、只读、排序
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS value_type TEXT NOT NULL DEFAULT 'string'
    CHECK (value_type IN ('string', 'number', 'bool', 'json'));
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS default_value JSONB;
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS description TEXT;
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS group_name TEXT NOT NULL DEFAULT 'system';
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS is_readonly BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS sort_order INT NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_system_settings_group ON system_settings (group_name, sort_order, key);

-- 2) 回填既有行的基础元数据。
--    正式名称与说明由应用启动时的 settings.EnsureCatalog 覆盖（catalog.go 是元数据唯一来源）。
UPDATE system_settings SET
    name = key,
    group_name = CASE
        WHEN key LIKE 'embedding.%' THEN 'embedding'
        WHEN key LIKE 'rerank.%'   THEN 'rerank'
        WHEN key LIKE 'etl.%'      THEN 'etl'
        WHEN key LIKE 'ai.%'       THEN 'ai'
        WHEN key LIKE 'auth.%'     THEN 'auth'
        ELSE 'system' END,
    value_type = CASE jsonb_typeof(value)
        WHEN 'string'  THEN 'string'
        WHEN 'number'  THEN 'number'
        WHEN 'boolean' THEN 'bool'
        ELSE 'json' END
WHERE name = '';

-- 3) 搬迁 users → system_settings 的 auth.* 键。
--    取「第一个 admin」，没有 admin 时取最早创建的用户，保证不丢凭据。
DO $$
DECLARE
    v_user RECORD;
BEGIN
    IF to_regclass('public.users') IS NULL THEN
        RETURN;
    END IF;

    SELECT * INTO v_user FROM users WHERE role = 'admin' AND is_active ORDER BY created_at LIMIT 1;
    IF v_user IS NULL THEN
        SELECT * INTO v_user FROM users ORDER BY created_at LIMIT 1;
    END IF;
    IF v_user IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
    VALUES
        ('auth.username', 'auth.username',
         to_jsonb(COALESCE(NULLIF(v_user.display_name, ''), v_user.username)), 'string', 'auth', FALSE, TRUE, 10),
        ('auth.user_handle', 'auth.user_handle',
         to_jsonb(encode(decode(replace(v_user.id::text, '-', ''), 'hex'), 'base64')), 'string', 'auth', FALSE, TRUE, 20),
        ('auth.password_hash', 'auth.password_hash',
         to_jsonb(v_user.password_hash), 'string', 'auth', FALSE, TRUE, 30),
        ('auth.password_updated_at', 'auth.password_updated_at',
         to_jsonb(v_user.updated_at::text), 'string', 'auth', FALSE, TRUE, 40),
        ('auth.must_change_password', 'auth.must_change_password',
         to_jsonb(v_user.must_change_password), 'bool', 'auth', FALSE, TRUE, 50),
        ('auth.failed_login_attempts', 'auth.failed_login_attempts',
         to_jsonb(v_user.failed_login_attempts), 'number', 'auth', FALSE, TRUE, 60),
        ('auth.locked_until', 'auth.locked_until',
         CASE WHEN v_user.locked_until IS NULL THEN 'null'::jsonb ELSE to_jsonb(v_user.locked_until::text) END,
         'string', 'auth', FALSE, TRUE, 70),
        ('auth.last_login_at', 'auth.last_login_at',
         CASE WHEN v_user.last_login_at IS NULL THEN 'null'::jsonb ELSE to_jsonb(v_user.last_login_at::text) END,
         'string', 'auth', FALSE, TRUE, 80),
        ('auth.otp_enabled', 'auth.otp_enabled',
         to_jsonb(v_user.otp_enabled), 'bool', 'auth', FALSE, TRUE, 90),
        ('auth.otp_confirmed_at', 'auth.otp_confirmed_at',
         CASE WHEN v_user.otp_confirmed_at IS NULL THEN 'null'::jsonb ELSE to_jsonb(v_user.otp_confirmed_at::text) END,
         'string', 'auth', FALSE, TRUE, 110),
        ('auth.otp_secret', 'auth.otp_secret',
         -- 旧表里存的是 settings.EncryptSecret 的产物：{"enc":true,"data":"<base64(nonce||ciphertext)>"}
         -- 的字节形式，直接转成 jsonb 才能被 settings.Service.Get 正确解密；
         -- 再包一层会破坏信封结构（data 里会变成 base64 的 JSON 文本）。
         CASE WHEN v_user.otp_secret_encrypted IS NULL THEN 'null'::jsonb
              ELSE v_user.otp_secret_encrypted::text::jsonb END,
         'string', 'auth', TRUE, TRUE, 100)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
END $$;

-- 4) 搬迁 user_passkeys → auth.passkeys（JSON 数组）
DO $$
BEGIN
    IF to_regclass('public.user_passkeys') IS NULL THEN
        RETURN;
    END IF;
    INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
    VALUES ('auth.passkeys', 'auth.passkeys',
        COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'id', p.id::text,
            'credential_id', encode(p.credential_id, 'base64'),
            'user_handle', encode(p.user_handle, 'base64'),
            'public_key', encode(p.public_key, 'base64'),
            'algorithm', p.algorithm,
            'aaguid', p.aaguid,
            'sign_count', p.sign_count,
            'transports', to_jsonb(p.transports),
            'name', p.name,
            'created_at', p.created_at::text,
            'last_used_at', p.last_used_at::text
        ) ORDER BY p.created_at) FROM user_passkeys p), '[]'::jsonb),
        'json', 'auth', FALSE, TRUE, 120)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
END $$;

-- 5) 搬迁 user_recovery_codes → auth.recovery_codes（JSON 数组）
DO $$
BEGIN
    IF to_regclass('public.user_recovery_codes') IS NULL THEN
        RETURN;
    END IF;
    INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
    VALUES ('auth.recovery_codes', 'auth.recovery_codes',
        COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'code_hash', r.code_hash,
            'created_at', r.created_at::text,
            'used_at', r.used_at::text
        ) ORDER BY r.created_at) FROM user_recovery_codes r), '[]'::jsonb),
        'json', 'auth', FALSE, TRUE, 130)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();
END $$;

-- 6) audit_logs 增加 username 列并回填（user_id 列本迁移保留，0010 再删）
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT 'DiTing';
DO $$
BEGIN
    IF to_regclass('public.users') IS NULL THEN
        RETURN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns
                   WHERE table_schema = 'public' AND table_name = 'audit_logs' AND column_name = 'user_id') THEN
        RETURN;
    END IF;
    UPDATE audit_logs a SET username = COALESCE(u.username, 'DiTing') FROM users u WHERE u.id = a.user_id;
END $$;
CREATE INDEX IF NOT EXISTS idx_audit_logs_username_time ON audit_logs (username, created_at DESC);
