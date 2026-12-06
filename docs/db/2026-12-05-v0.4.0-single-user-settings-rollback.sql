-- 回滚脚本：撤销 v0.4.0「单用户模式 + 通用 KV 存储」对数据库结构的改动。
--
-- 背景：v0.4.0 把 users / user_passkeys / user_recovery_codes 三张表的数据搬进
--       system_settings 的 auth.* 键（迁移 0007），并删掉了这三张表与四个用户外键列
--       （迁移 0008）。本脚本把结构与数据还原回 v0.3.0 的多用户形态。
--
-- 数据影响：**只能还原一个用户**。单用户模式本来就是一个身份，
--       auth.* 键里也只有这一个用户的数据；多用户时期的其它用户在 v0.4.0
--       迁移时就已经被丢弃（迁移 0007 只搬迁第一个 admin，无法恢复）。
--
-- 用法：在目标库执行本文件（默认 public schema，与其它回滚脚本一致；
--       应用表不在 public 时请把下面的 public. 限定名整体替换为实际 schema）。
--       执行后 `diting migrate` 会重新应用 0007 / 0008（schema_migrations 里的
--       两条记录也一并删除，让迁移器重新走一遍）。
--
-- 幂等性：脚本可重复执行；重复执行时已还原的数据会被覆盖为同样的值。
SET search_path = public;

-- 0) 先清掉迁移记录，避免迁移器在结构还原后又重放 0007 / 0008。
--    注意：本脚本的前提是同时回退到 v0.3.0 的代码；v0.3.0 没有 0007 / 0008 这两个迁移文件，
--    迁移记录清掉后它不会重放。若要继续用 v0.4.0 的代码，重新执行 `diting migrate` 即可
--    把 0007 / 0008 再应用一遍（数据会重新从还原后的 users 表搬迁）。
DO $$
BEGIN
    IF to_regclass('public.schema_migrations') IS NOT NULL THEN
        DELETE FROM public.schema_migrations
        WHERE version IN ('0007_single_user_settings', '0008_drop_users');
    END IF;
END $$;

-- 1) 重建用户表（DDL 抄自迁移 0001_auth.sql，保持与旧版本完全一致）。
CREATE TABLE IF NOT EXISTS public.users (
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

-- 2) 重建 Passkey 与恢复码表（DDL 抄自迁移 0001_auth.sql）。
CREATE TABLE IF NOT EXISTS public.user_passkeys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    user_handle BYTEA NOT NULL,
    public_key BYTEA NOT NULL,
    algorithm INTEGER NOT NULL,
    aaguid TEXT,
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT[],
    name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user_handle ON public.user_passkeys(user_handle);

CREATE TABLE IF NOT EXISTS public.user_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,                  -- SHA-256
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    used_at TIMESTAMPTZ,
    UNIQUE (user_id, code_hash)
);

-- 3) 把 system_settings 的 auth.* 键写回一行用户。
--    唯一标识优先用 auth.user_handle（迁移 0007 存的是原 users.id 的 16 字节 base64，
--    解回十六进制即可还原原 id）；没有该键时退回新建一个 id。
DO $$
DECLARE
    v_id       uuid;
    v_handle   text;
    v_username text;
    v_hash     text;
    v_otp      boolean;
    v_attempts integer;
    v_locked   text;
    v_last     text;
    v_must     boolean;
    v_otp_sec  bytea;
    v_otp_conf text;
BEGIN
    SELECT value #>> '{}' INTO v_handle
    FROM public.system_settings WHERE key = 'auth.user_handle';
    SELECT value #>> '{}' INTO v_username
    FROM public.system_settings WHERE key = 'auth.username';
    SELECT value #>> '{}' INTO v_hash
    FROM public.system_settings WHERE key = 'auth.password_hash';
    SELECT value #>> '{}' INTO v_attempts
    FROM public.system_settings WHERE key = 'auth.failed_login_attempts';
    SELECT value #>> '{}' INTO v_locked
    FROM public.system_settings WHERE key = 'auth.locked_until';
    SELECT value #>> '{}' INTO v_last
    FROM public.system_settings WHERE key = 'auth.last_login_at';
    SELECT value #>> '{}' INTO v_must
    FROM public.system_settings WHERE key = 'auth.must_change_password';
    SELECT value #>> '{}' INTO v_otp
    FROM public.system_settings WHERE key = 'auth.otp_enabled';
    SELECT value #>> '{}' INTO v_otp_conf
    FROM public.system_settings WHERE key = 'auth.otp_confirmed_at';

    -- 密码哈希缺失时无法还原用户行：直接退出，避免插入违反 NOT NULL 的脏数据。
    IF v_hash IS NULL OR v_hash = '' THEN
        RAISE NOTICE 'system_settings 里没有 auth.password_hash，跳过用户还原';
        RETURN;
    END IF;

    -- 由 user_handle 反推原 id；失败则新建一个。
    -- 迁移 0007 存的 user_handle 是「原 uuid 的 16 字节原始值」的 base64，
    -- 所以先 base64 解码取十六进制，再按 8-4-4-4-12 拼回 uuid 文本。
    BEGIN
        v_id := (
            SELECT substring(h, 1, 8) || '-' || substring(h, 9, 4) || '-' ||
                   substring(h, 13, 4) || '-' || substring(h, 17, 4) || '-' ||
                   substring(h, 21, 12)
            FROM (SELECT encode(decode(v_handle, 'base64'), 'hex') AS h) s
        )::uuid;
    EXCEPTION WHEN OTHERS THEN
        v_id := gen_random_uuid();
    END;

    -- OTP 密钥在 KV 里是 {"enc":true,"data":"<base64>"} 信封，取出明文再解 base64。
    SELECT decode(value #>> '{data}', 'base64') INTO v_otp_sec
    FROM public.system_settings
    WHERE key = 'auth.otp_secret' AND value #>> '{enc}' = 'true';

    INSERT INTO public.users (
        id, username, display_name, email, password_hash, role, is_active,
        otp_secret_encrypted, otp_enabled, otp_confirmed_at,
        failed_login_attempts, locked_until, must_change_password, last_login_at
    ) VALUES (
        v_id,
        COALESCE(NULLIF(v_username, ''), 'DiTing'),
        v_username,
        NULL,
        v_hash,
        'admin',
        TRUE,
        v_otp_sec,
        COALESCE(v_otp, FALSE),
        CASE WHEN v_otp_conf IS NULL OR v_otp_conf = '' THEN NULL ELSE v_otp_conf::timestamptz END,
        COALESCE(v_attempts, 0),
        CASE WHEN v_locked IS NULL OR v_locked = '' THEN NULL ELSE v_locked::timestamptz END,
        COALESCE(v_must, FALSE),
        CASE WHEN v_last IS NULL OR v_last = '' THEN NULL ELSE v_last::timestamptz END
    )
    ON CONFLICT (id) DO UPDATE SET
        username = EXCLUDED.username,
        display_name = EXCLUDED.display_name,
        password_hash = EXCLUDED.password_hash,
        otp_secret_encrypted = EXCLUDED.otp_secret_encrypted,
        otp_enabled = EXCLUDED.otp_enabled,
        otp_confirmed_at = EXCLUDED.otp_confirmed_at,
        failed_login_attempts = EXCLUDED.failed_login_attempts,
        locked_until = EXCLUDED.locked_until,
        must_change_password = EXCLUDED.must_change_password,
        last_login_at = EXCLUDED.last_login_at,
        updated_at = NOW();

    -- 4) Passkey 列表还原成行（JSON 数组 → 行）。
    INSERT INTO public.user_passkeys (
        id, user_id, credential_id, user_handle, public_key, algorithm,
        aaguid, sign_count, transports, name, created_at, last_used_at
    )
    SELECT
        COALESCE(NULLIF(p.item ->> 'id', ''), gen_random_uuid()::text)::uuid,
        v_id,
        decode(p.item ->> 'credential_id', 'base64'),
        decode(p.item ->> 'user_handle', 'base64'),
        decode(p.item ->> 'public_key', 'base64'),
        COALESCE((p.item ->> 'algorithm')::integer, 0),
        p.item ->> 'aaguid',
        COALESCE((p.item ->> 'sign_count')::integer, 0),
        ARRAY(SELECT jsonb_array_elements_text(p.item -> 'transports')),
        p.item ->> 'name',
        COALESCE((p.item ->> 'created_at')::timestamptz, NOW()),
        CASE WHEN p.item ->> 'last_used_at' IS NULL THEN NULL
             ELSE (p.item ->> 'last_used_at')::timestamptz END
    FROM public.system_settings s
    CROSS JOIN LATERAL jsonb_array_elements(COALESCE(s.value, '[]'::jsonb)) AS p(item)
    WHERE s.key = 'auth.passkeys'
    ON CONFLICT (credential_id) DO NOTHING;

    -- 5) 恢复码列表还原成行（JSON 数组 → 行）。
    INSERT INTO public.user_recovery_codes (user_id, code_hash, created_at, used_at)
    SELECT
        v_id,
        r.item ->> 'code_hash',
        COALESCE((r.item ->> 'created_at')::timestamptz, NOW()),
        CASE WHEN r.item ->> 'used_at' IS NULL THEN NULL
             ELSE (r.item ->> 'used_at')::timestamptz END
    FROM public.system_settings s
    CROSS JOIN LATERAL jsonb_array_elements(COALESCE(s.value, '[]'::jsonb)) AS r(item)
    WHERE s.key = 'auth.recovery_codes'
    ON CONFLICT (user_id, code_hash) DO NOTHING;
END $$;

-- 6) 把迁移 0008 删掉的四个用户外键列加回来。
ALTER TABLE public.auth_challenges   ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES public.users(id) ON DELETE CASCADE;
ALTER TABLE public.mcp_tokens        ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES public.users(id);
ALTER TABLE public.export_templates  ADD COLUMN IF NOT EXISTS created_by UUID REFERENCES public.users(id) ON DELETE SET NULL;
ALTER TABLE public.system_settings   ADD COLUMN IF NOT EXISTS updated_by UUID REFERENCES public.users(id) ON DELETE SET NULL;

-- 7) 把 0008 摘掉的外键约束加回来。
--    sessions.user_id 与 audit_logs.user_id 两列本身在 v0.4.0 里保留着（列不能删：
--    历史迁移 0001 在其上建了索引且不可修改），这里只补约束。
--    用 pg_constraint 判断是否已存在，保证脚本可重复执行。
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = to_regclass('public.sessions')
                     AND conname = 'sessions_user_id_fkey') THEN
        ALTER TABLE public.sessions
            ADD CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                   WHERE conrelid = to_regclass('public.audit_logs')
                     AND conname = 'audit_logs_user_id_fkey') THEN
        ALTER TABLE public.audit_logs
            ADD CONSTRAINT audit_logs_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE SET NULL;
    END IF;
END $$;

-- 8) 清掉 v0.4.0 引入的 KV 元数据列与审计用户名列，回到 v0.3.0 的结构。
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS name;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS value_type;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS default_value;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS description;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS group_name;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS is_readonly;
ALTER TABLE public.system_settings DROP COLUMN IF EXISTS sort_order;
ALTER TABLE public.audit_logs DROP COLUMN IF EXISTS username;
