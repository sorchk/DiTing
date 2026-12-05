SET search_path TO public;

-- 数据库升级脚本：v0.4.0 单用户模式 + system_settings 通用 KV 化（扩容阶段）
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0007_single_user_settings.sql 的 DDL
-- 保持一致：两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
--
-- 背景：谛听改为单用户模式（登录只需密码），认证状态不再由 users 表承载，
-- 而是以 auth.* 键写入 system_settings；system_settings 同时原地升级为
-- 承载全部系统状态的通用 KV 表（带名称/说明/默认值/类型/分组等元数据）。
--
-- 本脚本是**扩容阶段**（对应迁移 0006）：只做加法，不删列、不删表，
-- 旧版二进制仍可在执行后的库上正常运行。破坏性清理见
-- docs/db/2026-12-05-v0.4.0-drop-users.sql（对应迁移 0007）。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-05-v0.4.0-single-user-settings.sql
--
-- 说明：
--   - 首行的 SET search_path TO public 显式指定目标 schema。
--   - 本脚本可重复执行：扩列与建索引一律 IF NOT EXISTS；数据搬迁用
--     ON CONFLICT DO UPDATE，但只在「搬迁值非空且与库中现值相同或库中现值
--     为空」时才写入，避免重跑把新密码哈希覆盖回旧值。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 前置依赖：users / user_passkeys / user_recovery_codes / audit_logs /
--     system_settings 表（迁移 0001 / 0003）。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。
--   - 回滚脚本：docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql
--     （Task 9 产出；只能还原单个用户，不能还原多用户历史）。
-- 0007_single_user_settings.sql
-- 单用户模式 + system_settings 通用 KV 化（扩容阶段）。
-- 本迁移只做加法：不删列、不删表，旧版二进制仍可在迁移后的库上正常运行。
-- 破坏性清理见 0008_drop_users.sql。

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

-- 1b) 解除用户外键列的 NOT NULL 约束。
--     单用户模式下应用不再写 sessions.user_id 与 mcp_tokens.created_by，
--     但这两列在 0001 里是 NOT NULL，直接不写会违反约束。
--     本迁移只放宽约束（可回退），列本身留到收尾迁移才删。
--     这里逐列判断存在性：升级脚本可能已经被 DBA 手工执行过，
--     目标列可能已经不存在，此时必须跳过而不是报错。
DO $$
BEGIN
    IF to_regclass('sessions') IS NOT NULL
       AND EXISTS (SELECT 1 FROM pg_attribute
                   WHERE attrelid = to_regclass('sessions')
                     AND attname = 'user_id' AND NOT attisdropped) THEN
        ALTER TABLE sessions ALTER COLUMN user_id DROP NOT NULL;
    END IF;
    IF to_regclass('mcp_tokens') IS NOT NULL
       AND EXISTS (SELECT 1 FROM pg_attribute
                   WHERE attrelid = to_regclass('mcp_tokens')
                     AND attname = 'created_by' AND NOT attisdropped) THEN
        ALTER TABLE mcp_tokens ALTER COLUMN created_by DROP NOT NULL;
    END IF;
END $$;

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

-- 3) 搬迁 users → system_settings 的 auth.* 键，并搬迁该用户自己的 passkey 与恢复码。
--    取「第一个 admin」，没有 admin 时取最早创建的用户，保证不丢凭据。
--    凭据按 user_id 过滤：别的用户的 passkey / 恢复码不能挂到系统账号下。
--    搬迁在同一个 DO 块里完成，选人逻辑只有一份。
--    守卫用非限定名 to_regclass('users')：迁移由 `diting migrate` 在应用库上执行，
--    search_path 指向应用 schema，能命中的就是本库的表；测试库同理（测试 schema
--    自身带 users 表）。**不要写成 public. 限定名**——测试 schema 的 search_path
--    含 public，限定名会与搬迁语句口径不一致，且违反 testsupport 的约定。
DO $$
DECLARE
    v_user RECORD;
BEGIN
    IF to_regclass('users') IS NULL THEN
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
         to_jsonb(to_char(v_user.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')), 'string', 'auth', FALSE, TRUE, 40),
        ('auth.must_change_password', 'auth.must_change_password',
         to_jsonb(v_user.must_change_password), 'bool', 'auth', FALSE, TRUE, 50),
        ('auth.failed_login_attempts', 'auth.failed_login_attempts',
         to_jsonb(v_user.failed_login_attempts), 'number', 'auth', FALSE, TRUE, 60),
        ('auth.locked_until', 'auth.locked_until',
         CASE WHEN v_user.locked_until IS NULL THEN 'null'::jsonb
              ELSE to_jsonb(to_char(v_user.locked_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) END,
         'string', 'auth', FALSE, TRUE, 70),
        ('auth.last_login_at', 'auth.last_login_at',
         CASE WHEN v_user.last_login_at IS NULL THEN 'null'::jsonb
              ELSE to_jsonb(to_char(v_user.last_login_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) END,
         'string', 'auth', FALSE, TRUE, 80),
        ('auth.otp_enabled', 'auth.otp_enabled',
         to_jsonb(v_user.otp_enabled), 'bool', 'auth', FALSE, TRUE, 90),
        ('auth.otp_secret', 'auth.otp_secret',
         CASE WHEN v_user.otp_secret_encrypted IS NULL THEN 'null'::jsonb
              ELSE jsonb_build_object('enc', true, 'data', encode(v_user.otp_secret_encrypted, 'base64')) END,
         'string', 'auth', TRUE, TRUE, 100),
        ('auth.otp_confirmed_at', 'auth.otp_confirmed_at',
         CASE WHEN v_user.otp_confirmed_at IS NULL THEN 'null'::jsonb
              ELSE to_jsonb(to_char(v_user.otp_confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) END,
         'string', 'auth', FALSE, TRUE, 110)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
    WHERE jsonb_typeof(EXCLUDED.value) <> 'null'
      AND (jsonb_typeof(system_settings.value) = 'null' OR system_settings.value = EXCLUDED.value);

    -- 3.1) 该用户自己的 passkey（JSON 数组）
    IF to_regclass('user_passkeys') IS NOT NULL THEN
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
                'created_at', to_char(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                'last_used_at', CASE WHEN p.last_used_at IS NULL THEN 'null'::jsonb
                                     ELSE to_jsonb(to_char(p.last_used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) END
            ) ORDER BY p.created_at) FROM user_passkeys p WHERE p.user_id = v_user.id), '[]'::jsonb),
            'json', 'auth', FALSE, TRUE, 120)
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        WHERE jsonb_typeof(EXCLUDED.value) <> 'null'
          AND (jsonb_typeof(system_settings.value) = 'null' OR system_settings.value = EXCLUDED.value);
    END IF;

    -- 3.2) 该用户自己的恢复码（JSON 数组）
    IF to_regclass('user_recovery_codes') IS NOT NULL THEN
        INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
        VALUES ('auth.recovery_codes', 'auth.recovery_codes',
            COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'code_hash', r.code_hash,
                'created_at', to_char(r.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'),
                'used_at', CASE WHEN r.used_at IS NULL THEN 'null'::jsonb
                               ELSE to_jsonb(to_char(r.used_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')) END
            ) ORDER BY r.created_at) FROM user_recovery_codes r WHERE r.user_id = v_user.id), '[]'::jsonb),
            'json', 'auth', FALSE, TRUE, 130)
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()
        WHERE jsonb_typeof(EXCLUDED.value) <> 'null'
          AND (jsonb_typeof(system_settings.value) = 'null' OR system_settings.value = EXCLUDED.value);
    END IF;
END $$;

-- 4) audit_logs 增加 username 列并回填（user_id 列本迁移保留，收尾迁移再删）
--    系统触发（user_id IS NULL）的审计行标记为 'system'；用户操作行保留历史用户名。
--    这里逐项判断列是否存在：升级脚本可能已经被 DBA 手工执行过，
--    user_id 列可能已经不存在，此时必须跳过而不是报错。
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT 'DiTing';
DO $$
BEGIN
    IF to_regclass('audit_logs') IS NULL THEN
        RETURN;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_attribute
               WHERE attrelid = to_regclass('audit_logs')
                 AND attname = 'user_id' AND NOT attisdropped) THEN
        UPDATE audit_logs SET username = 'system' WHERE user_id IS NULL;
        IF to_regclass('users') IS NOT NULL THEN
            UPDATE audit_logs a SET username = COALESCE(u.username, 'DiTing')
            FROM users u WHERE u.id = a.user_id;
        END IF;
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_audit_logs_username_time ON audit_logs (username, created_at DESC);
