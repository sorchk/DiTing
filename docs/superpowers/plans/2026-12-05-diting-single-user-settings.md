# 单用户模式与通用 KV 存储（system_settings）实施计划

> **实施后记（2026-12-06）**：本计划已全部实施完成（T1–T9）。随后与 `feat/m1-backend`（M1.5 设置管理 / M2 向量能力 / M3 ETL·审计·合规导出）合并，合并带来的语义调整与最终口径记录在设计文档
> `docs/superpowers/specs/2026-12-05-diting-single-user-kv-design.md` §15（版本号由 v0.4.0 顺延为 **v0.5.0**；设置目录与设置接口与 M1.5 合并；`requireAdmin` 单用户下恒放行；审计查询改按 `username`；`mcp_tokens.created_by` / `export_templates.created_by` 外键列随 0008 迁移删除）。
> 计划正文保留原始任务编号与文件名（迁移 `0007_single_user_settings` / `0008_drop_users`，脚本 `2026-12-05-v0.4.0-*`）作为实施记录。


> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把谛听从多用户改为单用户（唯一显示名 `DiTing`，登录只需密码，MFA 为可选加强），并把 `system_settings` 原地升级为承载全部系统状态的通用 KV 表（带名称/说明/默认值/类型/分组等元数据）。

**Architecture:** 认证状态不再由 `users` 表承载，而是以 `auth.*` 键写入 `system_settings`；`value` 列保持 `JSONB`，敏感值沿用现有 AES-GCM 信封 `{"enc":true,"data":"base64(nonce‖ciphertext)>"}`（加解密代码零改动）。Go 侧 `internal/settings` 原地扩展（新增 `catalog.go` 作为键位元数据唯一来源 + `EnsureCatalog` 启动时同步元数据列），`internal/auth` / `internal/api` / `internal/mcp` / `internal/audit` / `cmd/diting` 去掉用户维度，删除 `users` 及三张用户相关表。

**Tech Stack:** Go 1.x + pgx/v5 + Postgres、Next.js 16 (App Router) + React 19 + TypeScript + Tailwind 4、pnpm。

**Spec:** `docs/superpowers/specs/2026-12-05-diting-single-user-kv-design.md`（本计划按该 spec 执行；spec 里的章节号 §N 可直接对照）

## Global Constraints

- 迁移文件名必须匹配 `^([0-9]{4})_([a-z0-9_]+)\.sql$`（`internal/store/migrate.go:37`）；**已发布的 0001–0005 一律不改**（`migrate.go:101-106` 按 SHA-256 校验和校验），结构调整一律新增迁移。
- `docs/db/` 升级脚本命名 `年-月-日-v当前版本号-功能名.sql`，**必须与迁移建出的结构完全一致**（`internal/store/migrate_test.go:795` `TestDocsDbScripts_MatchMigrations` 会双向比对列定义/约束/索引），且**必须可重复执行**（同一脚本连跑两次不报错）。
- DDL 与数据变更需经用户审核后执行；迁移脚本本身幂等（`ADD COLUMN IF NOT EXISTS` / `ON CONFLICT` / `DROP ... IF EXISTS`）。
- **不新增任何第三方依赖**（Go 与前端都不加）。WebAuthn 仍用浏览器原生 `navigator.credentials`。
- 敏感值加解密格式**不变**：`internal/settings/settings.go` 的 `encrypt`/`decrypt`/`gcm`/`secretHint` 一行都不改，密钥复用 `OTP_ENCRYPTION_KEY`，nonce 前置布局不变。
- 密码哈希算法不变（Argon2id，`internal/auth/password.go`）；CSRF 策略不变（`Origin`/`Referer` 必须等于 `PUBLIC_ORIGIN`，且写操作带 `X-DiTing-Request: 1`）。
- 限流参数不变：账号连续失败 5 次锁 15 分钟；同 IP 1 小时内失败 20 次冷却 15 分钟。
- `value` 列保持 `JSONB NOT NULL`，**「未设置」用 JSON null 表达**（`jsonb_typeof(value) = 'null'`），不改为可空列、不加 `enc:` 前缀。
- `audit_logs.username` 口径：用户操作写 `DiTing`，系统触发（CLI、定时任务、迁移）写 `'system'`，不留空。
- 版本号 v0.3.0 → **v0.4.0**（次版本号）；推送远程时加 `v0.4.0` tag。
- 前端禁用 `@radix-ui/*`（`web/scripts/check-no-radix.mjs` 会拦截）。
- 文档、注释、提交信息一律中文。

## Review Focus

以下五类输入/状况最容易被实现漏掉，每条都必须有测试钉住：

1. **未初始化的首次部署**：打开登录页必须看到「系统尚未初始化」并能进入 `/setup`，而不是一个没有去路的 404。
2. **重复初始化**：已设置密码后再调 `POST /setup` 必须返回 409，且**不得覆盖**已设置的密码哈希。
3. **连续输错 5 次**：账号被锁定 15 分钟，锁定期间即使密码正确也拒绝；登录成功后失败计数清零、锁定解除。
4. **「未设置」与「空字符串」必须区分**：未设置的布尔项读出 `false`；未设置的字符串项读出空串且可通过 `default_value` 回落；两者在 `GET /settings` 里的表现不同。
5. **迁移后的旧密文仍可用**：迁移前写入的 `embedding.api_key` 密文，迁移后仍能解密；且 `GET /settings` 永不回显任何明文密钥，只回显 `configured` 与末尾提示。

---

## 文件结构总览

**新增**

| 文件 | 职责 |
|---|---|
| `internal/settings/catalog.go` | 键名常量 + 键位元数据（名称/说明/类型/分组/敏感/只读/排序/默认值）的**唯一来源** |
| `internal/auth/passkey.go` | Passkey 凭据 JSON 结构、序列化、`sign_count` 克隆检测 |
| `internal/auth/recovery.go` | 恢复码生成、哈希、匹配与一次性标记 |
| `internal/store/migrations/0007_single_user_settings.sql` | 扩容迁移：`system_settings` 扩列 + 元数据回填 + `users`/凭据数据搬迁 + `audit_logs.username` 新增 |
| `internal/store/migrations/0008_drop_users.sql` | 收尾迁移：删 5 处外键列 + `audit_logs.user_id`，删 `users`/`user_passkeys`/`user_recovery_codes` |
| `docs/db/2026-12-05-v0.4.0-single-user-settings.sql` | 0006 的升级脚本（结构一致） |
| `docs/db/2026-12-05-v0.4.0-drop-users.sql` | 0007 的升级脚本（结构一致） |
| `docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql` | 回滚脚本（尽力还原一个用户） |
| `web/app/setup/page.tsx` | 初始化页：显示名 + 密码 + 初始化令牌 |

**删除**

| 文件 | 原因 |
|---|---|
| `internal/api/handlers_users.go` | 用户管理接口 |
| `internal/api/users.go` | 用户仓储层（`users` 表没了） |
| `web/app/(app)/admin/users/page.tsx` | 用户管理页 |

**修改**

| 文件 | 改动 |
|---|---|
| `internal/settings/settings.go` | `Set` 去掉 `by *uuid.UUID`；新增 `GetString`/`GetBool`/`GetInt`/`GetJSON`/`Items`/`Delete`/`EnsureCatalog`；`Get` 支持「值存在但为 JSON null」 |
| `internal/settings/settings_test.go` | 随签名与新方法更新 |
| `internal/auth/session.go` | `Create`/`Resolve`/`RevokeAllForUser`/`RevokeAllForUserExcept` 去掉用户维度 |
| `internal/auth/ratelimit.go` | 账号维度限流改读写 `system_settings` |
| `internal/auth/passkey.go`、`internal/auth/recovery.go` | 新增（见上表） |
| `internal/audit/recorder.go` | `Event.UserID *uuid.UUID` → `Username string` |
| `internal/mcp/tokens.go`、`auth.go`、`jsonrpc.go`、`audit_sink.go` | 去 `created_by` / `UserID` |
| `internal/api/api.go` | 删 `/users` 路由组与 `requireAdmin`；`currentUser` 精简；`requireAuth` 改读 settings；`Deps` 加 `Settings` |
| `internal/api/handlers_auth.go` | `handleSetup`/`handleLogin` 请求体改造 + 二因��骨架 |
| `internal/api/handlers_profile.go` | 改密走 settings；删「重置他人密码」；撤销改无条件 |
| `cmd/diting/admin.go`、`cmdtoken.go`、`serve.go` | 去用户名参数、去 `resolveTokenOwner`、初始化判据改 `auth.password_hash` |
| `internal/store/migrate_test.go` | 补 0006/0007 断言与 docs 脚本清单 |
| `web/lib/types.ts`、`web/components/app-shell.tsx`、`web/components/protected.tsx` | 去角色与 adminOnly |
| `web/app/login/page.tsx`、`web/app/(app)/profile/page.tsx`、`web/app/(app)/admin/settings/page.tsx`、`web/app/(app)/admin/{audit,etl,tokens}/page.tsx` | 见 Task 8 |

---

### Task 1: 扩容迁移 0006 —— 扩列 + 元数据回填 + 数据搬迁

**Files:**
- Create: `internal/store/migrations/0007_single_user_settings.sql`
- Create: `docs/db/2026-12-05-v0.4.0-single-user-settings.sql`
- Modify: `internal/store/migrate_test.go`（新增 `TestMigrate_SingleUserSettingsColumns`、`TestMigrate_SingleUserMovesUserData`，并把新脚本加进 `TestDocsDbScripts_MatchMigrations`（:806-812）与 `TestMigrate_CoexistsWithDocsScripts`（:904+）的 scripts 列表）

**Interfaces:**
- Consumes: 现有 `system_settings` 表（`0003_etl_settings.sql:61-67`：`key`/`value JSONB NOT NULL`/`is_secret`/`updated_by`/`updated_by UUID REFERENCES users(id) ON DELETE SET NULL`/`updated_at`）、`users` 表（`0001_auth.sql:22-33`）、`user_passkeys`、`user_recovery_codes`、`audit_logs`。
- Produces: `system_settings` 新增 7 列 `name`/`value_type`/`default_value`/`description`/`group_name`/`is_readonly`/`sort_order` 与索引 `idx_system_settings_group`；`audit_logs` 新增列 `username` 与索引 `idx_audit_logs_username_time`；`auth.*` 键（`auth.username`/`auth.user_handle`/`auth.password_hash`/`auth.password_updated_at`/`auth.must_change_password`/`auth.failed_login_attempts`/`auth.locked_until`/`auth.last_login_at`/`auth.otp_enabled`/`auth.otp_confirmed_at`/`auth.otp_secret`/`auth.passkeys`/`auth.recovery_codes`）写入 `system_settings`。**本任务不删任何列、不删任何表**，旧二进制仍可运行。

- [ ] **Step 1: 写失败测试 `TestMigrate_SingleUserSettingsColumns`**

在 `internal/store/migrate_test.go` 中新增（用 `testsupport.NewTestDB(t)` 建隔离 schema，`Migrate(ctx, pool)` 后查询 `information_schema.columns`）：

断言 `system_settings` 含列 `name`/`value_type`/`default_value`/`description`/`group_name`/`is_readonly`/`sort_order`；断言 `audit_logs` 含列 `username` 且 `is_nullable = 'NO'`；断言 `users` 表**仍然存在**（本迁移只扩容）；断言索引 `idx_system_settings_group` 与 `idx_audit_logs_username_time` 存在。

- [ ] **Step 2: 写失败测试 `TestMigrate_SingleUserMovesUserData`**

用 `loadMigrations()` 取出迁移列表，先用 `applyMigration(ctx, conn, m, checksum(m.body))` 只应用 0001–0005，再插入一行用户：

```sql
INSERT INTO users (username, display_name, password_hash, role, is_active, must_change_password, failed_login_attempts, otp_enabled)
VALUES ('admin', '运维管理员', '$argon2id$v=19$m=65536,t=3,p=4$xxx$yyy', 'admin', TRUE, TRUE, 3, FALSE)
```

（若 `0001_auth.sql` 里还有别的 NOT NULL 且无默认值的列，按该文件补齐。）然后应用 0006，断言：

- `system_settings` 中 `auth.username` 的值 = `运维管理员`；
- `auth.password_hash` 的值 = 上面那串哈希（**逐字符相等**）；
- `auth.must_change_password` = `true`、`auth.failed_login_attempts` = `3`、`auth.otp_enabled` = `false`；
- `auth.user_handle` 的值 base64 解码后**恰好 16 字节**；
- `auth.locked_until`、`auth.last_login_at`、`auth.otp_confirmed_at` 的值是 JSON null（用 `jsonb_typeof(value) = 'null'` 判定），不是空字符串；
- `auth.passkeys` 与 `auth.recovery_codes` 的值是 JSON 数组（`jsonb_typeof(value) = 'array'`）。

- [ ] **Step 3: 跑测试确认失败**

Run: `go test ./internal/store/ -run 'TestMigrate_SingleUser' -v`
Expected: FAIL —— 报 `column "name" does not exist` 或 `relation "idx_system_settings_group" does not exist`。

- [ ] **Step 4: 写迁移文件 `internal/store/migrations/0007_single_user_settings.sql`**

内容（逐字写入；注释用中文）：

```sql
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
         'string', 'auth', FALSE, TRUE, 100),
        ('auth.otp_secret', 'auth.otp_secret',
         CASE WHEN v_user.otp_secret_encrypted IS NULL THEN 'null'::jsonb
              ELSE jsonb_build_object('enc', true, 'data', encode(v_user.otp_secret_encrypted, 'base64')) END,
         'string', 'auth', TRUE, TRUE, 110)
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

-- 6) audit_logs 增加 username 列并回填（user_id 列本迁移保留，0007 再删）
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT 'DiTing';
DO $$
BEGIN
    IF to_regclass('public.users') IS NULL THEN
        RETURN;
    END IF;
    UPDATE audit_logs a SET username = COALESCE(u.username, 'DiTing') FROM users u WHERE u.id = a.user_id;
END $$;
CREATE INDEX IF NOT EXISTS idx_audit_logs_username_time ON audit_logs (username, created_at DESC);
```

> 注意两个易错点：`to_jsonb(NULL::text)` 返回 SQL NULL（不是 JSON null），会撞上 `value` 列的 `NOT NULL` 约束 —— 所以可空列一律用 `CASE WHEN ... IS NULL THEN 'null'::jsonb ELSE to_jsonb(...) END`；`jsonb_build_object` 内部传 NULL 会正确写成 JSON null，可以直接用。

- [ ] **Step 5: 写升级脚本 `docs/db/2026-12-05-v0.4.0-single-user-settings.sql`**

内容与 0006 迁移**完全一致**（`docsScriptBody` 会剥掉首行 `SET search_path`，脚本文件首行写 `SET search_path TO public;`）。脚本必须能连跑两次不报错。

- [ ] **Step 6: 把新脚本加进两个 docs 脚本清单**

在 `internal/store/migrate_test.go` 的 `TestDocsDbScripts_MatchMigrations`（:806-812）与 `TestMigrate_CoexistsWithDocsScripts`（:904+）的 `scripts` 切片中，在末尾追加 `"../../docs/db/2026-12-05-v0.4.0-single-user-settings.sql",`。

- [ ] **Step 7: 跑测试确认通过**

Run: `go test ./internal/store/ -run 'TestMigrate' -v`
Expected: PASS（含 `TestDocsDbScripts_MatchMigrations`、`TestMigrate_CoexistsWithDocsScripts`、`TestMigrate_Idempotent`）。

若 `TestDocsDbScripts_MatchMigrations` 报结构差异，按差异信息调整 **docs 脚本**（不是迁移），两侧必须一致。

- [ ] **Step 8: 提交**

```bash
git add internal/store/migrations/0007_single_user_settings.sql docs/db/2026-12-05-v0.4.0-single-user-settings.sql internal/store/migrate_test.go
git commit -m "feat(db): system_settings 扩列并搬迁用户认证数据到 auth.* 键"
```

---

### Task 2: `internal/settings` 扩展 —— catalog、类型化读取、Items、EnsureCatalog

**Files:**
- Create: `internal/settings/catalog.go`
- Modify: `internal/settings/settings.go`、`internal/settings/settings_test.go`
- Modify: `cmd/diting/serve.go`（启动时调用 `EnsureCatalog`）

**Interfaces:**
- Consumes: `system_settings` 表（Task 1 已扩列）。
- Produces（后续任务全部依赖这些名字）：
  - `settings.KeyAuthUsername` = `"auth.username"`、`KeyAuthUserHandle` = `"auth.user_handle"`、`KeyAuthPasswordHash` = `"auth.password_hash"`、`KeyAuthPasswordUpdatedAt` = `"auth.password_updated_at"`、`KeyAuthMustChangePassword` = `"auth.must_change_password"`、`KeyAuthFailedLoginAttempts` = `"auth.failed_login_attempts"`、`KeyAuthLockedUntil` = `"auth.locked_until"`、`KeyAuthLastLoginAt` = `"auth.last_login_at"`、`KeyAuthOTPEnabled` = `"auth.otp_enabled"`、`KeyAuthOTPSecret` = `"auth.otp_secret"`、`KeyAuthOTPConfirmedAt` = `"auth.otp_confirmed_at"`、`KeyAuthPasskeys` = `"auth.passkeys"`、`KeyAuthRecoveryCodes` = `"auth.recovery_codes"`、`KeySetupToken` = `"auth.setup_token"`（已存在）。
  - `type Meta struct { Name string; ValueType string; Description string; Group string; IsSecret bool; IsReadonly bool; SortOrder int; DefaultValue any }`
  - `var Catalog map[string]Meta` —— 键位元数据唯一来源。
  - `type Item struct { Key string; Name string; Value any; ValueType string; DefaultValue any; Description string; Group string; IsSecret bool; IsReadonly bool; SortOrder int; UpdatedAt time.Time; Configured bool; Hint string }`
  - `func (s *Service) GetString(ctx context.Context, key string) (string, bool, error)`
  - `func (s *Service) GetBool(ctx context.Context, key string) (bool, bool, error)`
  - `func (s *Service) GetInt(ctx context.Context, key string) (int, bool, error)`
  - `func (s *Service) GetJSON(ctx context.Context, key string, into any) (bool, error)`
  - `func (s *Service) Items(ctx context.Context, group string) ([]Item, error)`
  - `func (s *Service) Delete(ctx context.Context, key string) error`
  - `func (s *Service) EnsureCatalog(ctx context.Context) error`
  - `func (s *Service) Set(ctx context.Context, key string, val any, secret bool) error`（**签名去掉 `by *uuid.UUID`**）

- [ ] **Step 1: 写失败测试**

在 `internal/settings/settings_test.go` 新增用例（沿用该文件现有的建库/写库辅助函数）：

1. `TestGetString_UnsetVsEmpty`：`Set(ctx, "k", "", false)` 后 `GetString` 返回 `("", true, nil)`；对一个**不存在**的键返回 `("", false, nil)`；对一个值为 JSON null 的键返回 `("", true, nil)`（存在但未设置）。
2. `TestGetBoolAndGetInt`：写入 `true` / `42` 后分别读出；写入 JSON null 后分别得到 `false` 与 `0`，且第二个返回值仍为 `true`（键存在）。
3. `TestGetJSON`：写入 `[]map[string]any{{"id":"a"}}` 后 `GetJSON` 到 `[]map[string]any` 成功；键不存在时返回 `false` 且不改动目标变量。
4. `TestItems_ReturnsCatalogMetadata`：`EnsureCatalog` 后 `Items(ctx, "")` 返回的条目里包含 `auth.username`（`Name == "系统显示名"`、`Group == "auth"`、`IsReadonly == true`）与 `embedding.api_key`（`IsSecret == true`）。
5. `TestItems_SecretValueRedacted`：`Set(ctx, "embedding.api_key", "sk-secret-value", true)` 后 `Items` 里该项 `Value` 为空、`Configured == true`、`Hint` 非空，且 `Hint` 不等于明文。
6. `TestEnsureCatalog_DoesNotOverwriteValue`：先 `Set(ctx, "embedding.base_url", "https://x", false)`，再 `EnsureCatalog`，再 `Get` 该键仍为 `https://x`。
7. `TestEnsureCatalog_DoesNotOverwriteIsSecret`：先 `Set(ctx, "embedding.api_key", "sk-1", true)`（密文入库），`EnsureCatalog` 后 `Get` 该键仍能解出 `sk-1`。
8. `TestDelete`：写入后 `Delete`，再 `Get` 返回 `(nil, false, nil)`。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/settings/ -run 'TestGetString_UnsetVsEmpty|TestItems_ReturnsCatalogMetadata|TestEnsureCatalog' -v`
Expected: FAIL —— 编译错误 `undefined: settings.GetString` / `undefined: settings.Catalog`。

- [ ] **Step 3: 写 `internal/settings/catalog.go`**

内容：上表全部键名常量 + `Meta` 结构体 + `Catalog` map。`Catalog` 至少包含这些条目（名称/说明按 spec §5.2）：

| key | Name | ValueType | Group | IsSecret | IsReadonly | SortOrder |
|---|---|---|---|---|---|---|
| `auth.username` | 系统显示名 | string | auth | 否 | 是 | 10 |
| `auth.user_handle` | WebAuthn 用户句柄 | string | auth | 否 | 是 | 20 |
| `auth.password_hash` | 密码哈希 | string | auth | 否 | 是 | 30 |
| `auth.password_updated_at` | 密码最后修改时间 | string | auth | 否 | 是 | 40 |
| `auth.must_change_password` | 需要修改密码 | bool | auth | 否 | 是 | 50 |
| `auth.failed_login_attempts` | 连续登录失败次数 | number | auth | 否 | 是 | 60 |
| `auth.locked_until` | 锁定截止时间 | string | auth | 否 | 是 | 70 |
| `auth.last_login_at` | 最后登录时间 | string | auth | 否 | 是 | 80 |
| `auth.otp_enabled` | 启用 TOTP 二次认证 | bool | auth | 否 | 是 | 90 |
| `auth.otp_secret` | TOTP 密钥 | string | auth | **是** | 是 | 100 |
| `auth.otp_confirmed_at` | TOTP 确认时间 | string | auth | 否 | 是 | 110 |
| `auth.passkeys` | Passkey 凭据 | json | auth | 否 | 是 | 120 |
| `auth.recovery_codes` | 恢复码 | json | auth | 否 | 是 | 130 |
| `auth.setup_token` | 初始化令牌 | string | auth | **是** | 是 | 140 |
| `embedding.base_url` | Embedding 服务地址 | string | embedding | 否 | 否 | 10 |
| `embedding.api_key` | Embedding API Key | string | embedding | **是** | 否 | 20 |
| `embedding.model` | Embedding 模型名 | string | embedding | 否 | 否 | 30 |
| `embedding.dim` | 向量维度 | number | embedding | 否 | 否 | 40 |
| `embedding.timeout` | Embedding 超时（秒） | number | embedding | 否 | 否 | 50 |
| `rerank.base_url` | Rerank 服务地址 | string | rerank | 否 | 否 | 10 |
| `rerank.api_key` | Rerank API Key | string | rerank | **是** | 否 | 20 |
| `rerank.model` | Rerank 模型名 | string | rerank | 否 | 否 | 30 |
| `rerank.timeout` | Rerank 超时（秒） | number | rerank | 否 | 否 | 40 |
| `ai.proxy` | AI 请求代理 | string | ai | 否 | 否 | 10 |
| `etl.sync_interval` | 同步周期（秒） | number | etl | 否 | 否 | 10 |
| `etl.user_agent` | 抓取 User-Agent | string | etl | 否 | 否 | 20 |
| `etl.proxy` | 抓取代理 | string | etl | 否 | 否 | 30 |
| `etl.avd_enabled` | 启用 AVD 源 | bool | etl | 否 | 否 | 40 |
| `etl.avd_crawl_interval` | AVD 抓取周期（秒） | number | etl | 否 | 否 | 50 |

`Description` 字段各写一句中文说明（面向界面展示），`DefaultValue`：仅 `auth.username` = `"DiTing"`、`auth.must_change_password` = `false`、`auth.failed_login_attempts` = `0`、`auth.otp_enabled` = `false`、`auth.passkeys` = `[]any{}`、`auth.recovery_codes` = `[]any{}`、`etl.avd_enabled` = `false`，其余留 `nil`。

- [ ] **Step 4: 扩展 `internal/settings/settings.go`**

改动点：

1. `Set` 签名改为 `func (s *Service) Set(ctx context.Context, key string, val any, secret bool) error`：SQL 去掉 `updated_by`；`INSERT ... ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, is_secret = EXCLUDED.is_secret, updated_at = NOW()`；`INSERT` 分支的元数据列取自 `Catalog`（命中则用 `Catalog[key]`，未命中则 `name = key`、`group_name` 取 key 的前缀段、`value_type` 按值的 JSON 类型推断、`is_secret = secret`）。
2. `Get` 语义扩展：值是 JSON null 时返回 `(nil, true, nil)`（键存在但未设置）；其余行为不变。
3. 新增 `GetString` / `GetBool` / `GetInt` / `GetJSON`：内部取 `Get` 的值后做类型转换；值不存在或为 nil 时返回零值 + `false`；类型不匹配时返回错误（如 `GetInt` 拿到字符串）。
4. 新增 `Items(ctx, group)`：`SELECT key, name, value, value_type, default_value, description, group_name, is_secret, is_readonly, sort_order, updated_at FROM system_settings ORDER BY group_name, sort_order, key`；`group != ""` 时加 `WHERE group_name = $1`；敏感项把 `Value` 置为 `""`、置 `Configured = (值非 JSON null)`、`Hint = secretHint(解密后的值)`（沿用现有 `secretHint` 与 `secretHintLen = 4`）。
5. 新增 `Delete(ctx, key)`：`DELETE FROM system_settings WHERE key = $1`，并清缓存。
6. 新增 `EnsureCatalog(ctx)`：遍历 `Catalog`，对每个键执行 `INSERT INTO system_settings (key, name, value, value_type, default_value, description, group_name, is_secret, is_readonly, sort_order) VALUES (...) ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, value_type = EXCLUDED.value_type, default_value = EXCLUDED.default_value, description = EXCLUDED.description, group_name = EXCLUDED.group_name, is_readonly = EXCLUDED.is_readonly, sort_order = EXCLUDED.sort_order`；**冲突时不更新 `value`，也不更新 `is_secret`**（避免把已加密的旧值当成明文、或反之）；`value` 一律写 `'null'::jsonb`；`default_value` 以 `json.RawMessage` 传入。
7. **不要改** `encrypt` / `decrypt` / `gcm` / `secretHint` / `Effective` / `All` / `Invalidate` / `New` 的既有行为（`Effective` 的 `value → default_value → envDefault` 回落链要加上 `default_value` 这一级）。

- [ ] **Step 5: 跑测试确认通过**

Run: `go test ./internal/settings/ -v`
Expected: PASS（8 个新用例 + 原有用例）。原有用例里若有依赖 `Set` 旧签名的调用（带 `by *uuid.UUID`），在本步一并改成新签名。

- [ ] **Step 6: 在 `cmd/diting/serve.go` 启动路径调用 `EnsureCatalog`**

在服务启动、拿到 `settings.Service` 之后、开始监听之前调用 `svc.EnsureCatalog(ctx)`，失败则返回错误终止启动（记日志 `初始化 system_settings 键位元数据失败`）。同时把 `cmd/diting/admin.go` 里对 `svc.Set` 的调用（`:303`）改成新签名——这是编译所必需的最小改动。

- [ ] **Step 7: 跑全量编译与测试**

Run: `go build ./... && go test ./...`
Expected: PASS（`cmd/diting` 可能因 `Set` 签名变化报错，本步已修好；其他包应全绿）。

- [ ] **Step 8: 提交**

```bash
git add internal/settings/catalog.go internal/settings/settings.go internal/settings/settings_test.go cmd/diting/serve.go cmd/diting/admin.go
git commit -m "feat(settings): system_settings 扩展为带元数据的通用 KV 存储"
```

---

### Task 3: `internal/auth` —— 会话与限流去用户维度

**Files:**
- Modify: `internal/auth/session.go`、`internal/auth/ratelimit.go`
- Create: `internal/auth/passkey.go`、`internal/auth/recovery.go`
- Test: `internal/auth/session_test.go`、`internal/auth/ratelimit_test.go`（若不存在则新建）

**Interfaces:**
- Consumes: `settings.Service`（Task 2 的 `GetString`/`GetBool`/`GetInt`/`Set`）、`settings.KeyAuth*` 常量。
- Produces:
  - `type Session struct { ID uuid.UUID; AuthLevel string; ExpiresAt time.Time }`（**删 `UserID`**）
  - `func (m *SessionManager) Create(ctx context.Context, level, ip, ua string) (string, error)`
  - `func (m *SessionManager) RevokeAll(ctx context.Context) error`
  - `func (m *SessionManager) RevokeAllExcept(ctx context.Context, keepID uuid.UUID) error`
  - `func NewLimiter(pool *pgxpool.Pool, svc *settings.Service) *Limiter`
  - `func (l *Limiter) AccountLock(ctx context.Context) (bool, time.Time, error)`
  - `func (l *Limiter) RecordFailure(ctx context.Context) error`
  - `func (l *Limiter) Reset(ctx context.Context) error`
  - `type PasskeyCredential struct { ID string `json:"id"`; CredentialID string `json:"credential_id"`; UserHandle string `json:"user_handle"`; PublicKey string `json:"public_key"`; Algorithm int `json:"algorithm"`; AAGUID string `json:"aaguid"`; SignCount int64 `json:"sign_count"`; Transports []string `json:"transports"`; Name string `json:"name"`; CreatedAt string `json:"created_at"`; LastUsedAt *string `json:"last_used_at"` }`
  - `func LoadPasskeys(ctx context.Context, svc *settings.Service) ([]PasskeyCredential, error)`、`func SavePasskeys(ctx context.Context, svc *settings.Service, list []PasskeyCredential) error`
  - `func CheckPasskeySignCount(prev, next int64) bool`（`next <= prev` 返回 false —— 视为克隆信号）
  - `func GenerateRecoveryCodes(n int) ([]string, error)`（n 组，形如 `XXXX-XXXX`，字符集去掉易混字符）、`func HashRecoveryCode(code string) string`（SHA-256 hex）、`func VerifyRecoveryCode(list []RecoveryCode, code string) (int, bool)`

- [ ] **Step 1: 写失败测试（会话）**

`TestSession_CreateAndResolve_NoUser`：建库 → `Create(ctx, "password", "127.0.0.1", "ua")` 返回 token → `Resolve(ctx, token)` 得到 `Session{AuthLevel: "password"}`，且 `Session` 结构体**没有** `UserID` 字段（编译期即保证）；`TestSession_RevokeAllExcept`：建两个会话，`RevokeAllExcept(ctx, keepID)` 后 keep 仍可 resolve，另一个不可。

- [ ] **Step 2: 写失败测试（限流）**

`TestLimiter_AccountFailureLocksAfterFive`：连续调 `RecordFailure(ctx)` 5 次 → `AccountLock(ctx)` 返回 `(true, 锁定时间, nil)`，锁定时间在 15 分钟 ±1 分钟内。
`TestLimiter_ResetClearsLock`：锁定后调 `Reset(ctx)` → `AccountLock` 返回 `(false, 零值, nil)`，且 `GetInt(ctx, settings.KeyAuthFailedLoginAttempts)` 为 `0`。
`TestLimiter_IPDimensionUnchanged`：`IPFailures` / `IPBlocked` / `IPBlock` 行为与改造前一致（仍查 `audit_logs`）。

- [ ] **Step 3: 跑测试确认失败**

Run: `go test ./internal/auth/ -v`
Expected: FAIL —— 编译错误（`Session.UserID` 不存在、`NewLimiter` 参数不匹配）。

- [ ] **Step 4: 改 `internal/auth/session.go`**

- `Session` 删除 `UserID uuid.UUID`。
- `Create(ctx, userID, level, ip, ua)` → `Create(ctx, level, ip, ua)`：INSERT 去掉 `user_id` 列。
- `Resolve` 的 SELECT 去掉 `user_id`。
- `RevokeAllForUser(ctx, userID)` → `RevokeAll(ctx)`：`UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL`。
- `RevokeAllForUserExcept(ctx, userID, keepID)` → `RevokeAllExcept(ctx, keepID)`：同上并加 `AND id <> $1`。

- [ ] **Step 5: 改 `internal/auth/ratelimit.go`**

- `Limiter` 增加字段 `settings *settings.Service`；`NewLimiter(pool *pgxpool.Pool, svc *settings.Service) *Limiter`。
- `AccountLock(ctx)`：读 `settings.KeyAuthLockedUntil`（字符串，RFC3339）；值为空/解析失败 → `(false, 零值, nil)`；未到时间 → `(false, 零值, nil)`；已到期 → `(false, 零值, nil)`；未到期 → `(true, 锁定时间, nil)`。**保留常量** `MaxAccountFailures = 5`、`AccountLockDuration = 15 * time.Minute`。
- `RecordFailure(ctx)`：读 `settings.KeyAuthFailedLoginAttempts`（int，缺失按 0）；+1 后写回；若新值 `>= MaxAccountFailures`，写 `settings.KeyAuthLockedUntil` = `time.Now().Add(AccountLockDuration).UTC().Format(time.RFC3339)`。
- `Reset(ctx)`：写 `settings.KeyAuthFailedLoginAttempts` = `0`，写 `settings.KeyAuthLockedUntil` = `""`（空串表示未设置）。
- `IPFailures` / `IPBlocked` / `IPBlock` **一行不改**。
- 注意 `settings.Set` 的 `secret` 参数：`auth.*` 的这些键都不是敏感项，一律传 `false`。

- [ ] **Step 6: 写 `internal/auth/passkey.go` 与 `internal/auth/recovery.go`**

`passkey.go`：`PasskeyCredential` 结构体（字段见 Interfaces）；`LoadPasskeys` 用 `settings.GetJSON(ctx, settings.KeyAuthPasskeys, &list)`；`SavePasskeys` 用 `settings.Set(ctx, settings.KeyAuthPasskeys, list, false)`；`CheckPasskeySignCount(prev, next int64) bool` 返回 `next > prev`。

`recovery.go`：`type RecoveryCode struct { CodeHash string `json:"code_hash"`; CreatedAt string `json:"created_at"`; UsedAt *string `json:"used_at"` }`；`GenerateRecoveryCodes(n int)` 用 `crypto/rand` 生成分组码；`HashRecoveryCode(code)` = `hex(sha256(code))`；`VerifyRecoveryCode(list []RecoveryCode, code string) (int, bool)` 返回命中下标。

- [ ] **Step 7: 跑测试确认通过**

Run: `go test ./internal/auth/ -v`
Expected: PASS。

- [ ] **Step 8: 提交**

```bash
git add internal/auth
git commit -m "feat(auth): 会话与账号限流去掉用户维度，改读写 system_settings"
```

---

### Task 4: `internal/audit` 与 `internal/mcp` —— 去用户字段

**Files:**
- Modify: `internal/audit/recorder.go`、`internal/mcp/tokens.go`、`internal/mcp/auth.go`、`internal/mcp/jsonrpc.go`、`internal/mcp/audit_sink.go`
- Test: 对应的 `*_test.go`

**Interfaces:**
- Consumes: Task 1 的 `audit_logs.username` 列（NOT NULL DEFAULT 'DiTing'）。
- Produces:
  - `type Event struct { Username string; Action string; Detail map[string]any; IP string; MCPTokenID *uuid.UUID }`（**`UserID *uuid.UUID` 换成 `Username string`**）
  - `func (r *Recorder) Log(ctx context.Context, ev Event) error` —— `ev.Username == ""` 时写入 `'system'`
  - `internal/mcp`：`TokenSummary` 与 `TokenInfo` **删除 `CreatedBy` 字段**；`CreateToken` 签名去掉 `createdBy uuid.UUID` 参数。

- [ ] **Step 1: 写失败测试**

`internal/audit`：`TestRecorder_LogWritesUsername` —— 记一条 `Event{Username: "DiTing", Action: "auth.login_success"}`，查 `audit_logs` 的 `username` = `'DiTing'`；记一条 `Event{Action: "etl.sync"}`（不填 Username），查 `username` = `'system'`。

`internal/mcp`：`TestCreateToken_NoCreatedBy` —— 创建令牌后查 `mcp_tokens` 行不含 `created_by` 列（该列在 Task 7 才物理删除，这里断言 SQL 不再引用它）。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/audit/ ./internal/mcp/ -v`
Expected: FAIL —— 编译错误（`Event.UserID` 不存在 / `CreatedBy` 字段不存在）。

- [ ] **Step 3: 改 `internal/audit/recorder.go`**

- `Event.UserID *uuid.UUID` → `Username string`。
- `Log` 里：`username := ev.Username; if username == "" { username = "system" }`，INSERT 语句改为 `INSERT INTO audit_logs (username, mcp_token_id, action, detail, ip) VALUES ($1,$2,$3,$4,$5)`（列名与顺序以现有语句为准，只把 `user_id` 换成 `username`）。

- [ ] **Step 4: 改 `internal/mcp` 四个文件**

- `tokens.go`：`CreateToken(ctx, name, tokenPrefix, tokenHash, expiresAt)`（去掉 `createdBy uuid.UUID`）；INSERT 去掉 `created_by` 列；`TokenSummary` 删 `CreatedBy` 字段；`ListTokens` 的 SELECT 去掉 `created_by`。
- `auth.go`：查令牌的 SELECT 去掉 `created_by`。
- `jsonrpc.go`：`TokenInfo` 删 `CreatedBy`；`UserID` 字段删除。
- `audit_sink.go`：`UserID: ev.UserID` → `Username: ev.Username`。

- [ ] **Step 5: 跑测试确认通过**

Run: `go test ./internal/audit/ ./internal/mcp/ -v && go build ./...`
Expected: PASS；`go build` 可能在 `internal/api`、`cmd/diting` 报错（它们还引用旧字段），**这属于 Task 5/6 的范围**，本任务先只保证这两个包自身通过。

- [ ] **Step 6: 提交**

```bash
git add internal/audit internal/mcp
git commit -m "feat(audit,mcp): 审计与 MCP 令牌去掉用户外键字段"
```

---

### Task 5: `internal/api` —— 去用户接口、登录只留密码、初始化

**Files:**
- Delete: `internal/api/handlers_users.go`、`internal/api/users.go`
- Modify: `internal/api/api.go`、`internal/api/handlers_auth.go`、`internal/api/handlers_profile.go`
- Test: `internal/api/api_test.go`、`internal/api/smoke_test.go`、`internal/api/handlers_profile_test.go`（新增 `internal/api/handlers_auth_test.go`）

**Interfaces:**
- Consumes: `settings.Service`、Task 3 的 `SessionManager`/`Limiter` 新签名、Task 4 的 `audit.Event{Username}`。
- Produces:
  - `Deps` 增加字段 `Settings *settings.Service`。
  - `type currentUser struct { Username string; MustChangePassword bool; OTPEnabled bool; PasskeyCount int }`
  - `POST /api/v1/setup` 请求体 `{password string, display_name string, bootstrap_token string}`；未初始化成功时返回 `201 {"ok":true,"must_change_password":true}`；已初始化时返回 `409 {"error":{"code":"setup_already_completed"}}`。
  - `POST /api/v1/auth/login` 请求体 `{password string}`；成功且未启用 OTP 时返回会话 Cookie + `{"ok":true}`；启用 OTP 时返回 `{"need_second_factor":true,"challenge_id":"...","available_factors":["otp","passkey","recovery"]}`。
  - `GET /api/v1/auth/me` 返回 `{"username","display_name","must_change_password","otp_enabled","passkey_count","last_login_at","created_at"}`。
  - `POST /api/v1/auth/login/otp`、`/auth/login/passkey/options`、`/auth/login/passkey/verify`、`/auth/login/recovery`：本轮返回 `501 {"error":{"code":"not_implemented","message":"..."}}`。
  - `POST /api/v1/profile/password`：请求体 `{current_password, new_password}`；成功后撤销除当前会话外的全部会话。

- [ ] **Step 1: 写失败测试**

`internal/api/handlers_auth_test.go`（新建，沿用 `api_test.go` 里构造 `*Server` 与测试库的辅助函数）：

1. `TestSetup_ThenLogin_ThenMe`：调 `POST /setup`（带 `bootstrap_token`，值取 `settings.GetString(ctx, settings.KeySetupToken)`）→ 期望 201；再调 `POST /auth/login` 带正确密码 → 期望 200 且拿到会话 Cookie；再调 `GET /auth/me` → 期望 `username` = 请求里传的 `display_name`（未传则 `DiTing`）、`must_change_password` = true。
2. `TestSetup_AlreadyCompleted_Returns409`：连续调两次 `POST /setup` → 第二次 409，且 `auth.password_hash` 未被改写（前后相等）。
3. `TestLogin_WrongPassword_NoUserLookup`：请求体只有密码（不含用户名），密码错误 → 401，且错误信息**不得**泄露「用户不存在」。
4. `TestLogin_NotConfigured_ReturnsSetupNotConfigured`：未初始化（无 `auth.password_hash`）时调 `POST /auth/login` → 期望 404 且错误码 `setup_not_configured`。
5. `TestLogin_LockedAccount_Rejected`：先把 `auth.failed_login_attempts` 置 4 并调 `RecordFailure` 一次（凑够 5 次）→ 正确密码登录仍被拒（403/429，错误码 `account_locked`）。
6. `TestLogin_Success_ResetsFailureCounter`：先置 `auth.failed_login_attempts` = 3，登录成功 → 计数归 0。

`internal/api/handlers_profile_test.go`：改密成功后 `auth.must_change_password` = false、`auth.password_updated_at` 非空。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/api/ -run 'TestSetup_|TestLogin_' -v`
Expected: FAIL —— 编译错误或断言失败。

- [ ] **Step 3: 改 `internal/api/api.go`**

- 删除 `/users` 路由组（原 `api.go:102-106`）与 `requireAdmin` 中间件（原 `api.go:268-281`）。
- `Deps` 增加 `Settings *settings.Service`。
- `currentUser`（原 `:132-137`）改为 `{Username string; MustChangePassword bool; OTPEnabled bool; PasskeyCount int}`。
- `requireAuth`（原 `:208-241`）：会话解析成功后，从 `d.Settings` 读 `auth.username`（缺失回落 `"DiTing"`）、`auth.must_change_password`、`auth.otp_enabled`、`auth.passkeys`（取数组长度）填 `currentUser`；不再 `loadUserCtx(sess.UserID)`。
- `mustChangePasswordGuard`（原 `:246-265`）的白名单保持不变。
- 审计写入处（`Event`）把 `Username` 填成 `currentUser.Username`（若原来写的是 `sess.UserID`）。

- [ ] **Step 4: 改 `internal/api/handlers_auth.go`**

- `handleSetup`：解析 `{password, display_name, bootstrap_token}`；从 `settings` 读 `auth.setup_token` 校验（允许 `bootstrap_token` 为空时由 `SETUP_TOKEN` 环境变量兜底，逻辑沿用现状）；若 `auth.password_hash` 存在且非 JSON null → 409 `setup_already_completed`；否则写入 `auth.password_hash`（`settings.Set(..., false)`）、`auth.username`（`display_name` 为空则 `"DiTing"`）、`auth.user_handle`（16 字节随机 → base64）、`auth.must_change_password` = true、`auth.failed_login_attempts` = 0、`auth.locked_until` = `""`。
- `handleLogin`：解析 `{password}`；未初始化 → 404 `setup_not_configured`；`Limiter.AccountLock` 命中 → 拒绝（错误码 `account_locked`）；校验密码（复用 `internal/auth/password.go` 的校验函数，Argon2id）；失败 → `Limiter.RecordFailure` + 审计 + 401；成功 → `Limiter.Reset` + 写 `auth.last_login_at`；若 `auth.otp_enabled` 为 true → 建 `auth_challenges` 行（`kind = 'login_otp'`，`challenge` 存随机字节，`expires_at` 5 分钟）并返回 `need_second_factor`，**此时不建会话**；否则 `SessionManager.Create(ctx, "password", ip, ua)` 建会话。
- 新增四个二因子路由处理器，统一返回 `501 not_implemented`（路径与 Interfaces 一致）。

- [ ] **Step 5: 改 `internal/api/handlers_profile.go`**

- `handleChangePassword`：校验当前密码 → 写 `auth.password_hash`（新哈希）、`auth.password_updated_at`（RFC3339）、`auth.must_change_password` = false、`auth.failed_login_attempts` = 0、`auth.locked_until` = `""` → `SessionManager.RevokeAllExcept(ctx, 当前会话 ID)`。
- 删除「重置他人密码」的处理器与路由（单用户没有他人）。
- 原 `revokeAllForUser`（`:199`）与撤销令牌语句（`:204`）改为无条件撤销（`RevokeAll` / `RevokeAllExcept`）。
- `GET /auth/me` 的响应体按 Interfaces 的字段名输出。

- [ ] **Step 6: 删除用户接口文件并清理路由**

Delete `internal/api/handlers_users.go`、`internal/api/users.go`；`api.go` 中对它们的引用（`handleCreateUser` 等）一并删除。

- [ ] **Step 7: 跑测试确认通过**

Run: `go test ./internal/api/ -v`
Expected: PASS。

- [ ] **Step 8: 提交**

```bash
git add internal/api
git commit -m "feat(api): 单用户模式——删除用户管理接口，登录只需密码，新增初始化流程"
```

---

### Task 6: `cmd/diting` —— CLI 适配

**Files:**
- Modify: `cmd/diting/admin.go`、`cmd/diting/cmdtoken.go`、`cmd/diting/serve.go`
- Test: `cmd/diting/admin_test.go`（若存在）

**Interfaces:**
- Consumes: Task 2 的 `settings.Service`、Task 3 的 `Limiter`、Task 5 的 `Deps.Settings`。
- Produces:
  - `diting admin reset-password [--allow-remote]`：**不再接受用户名位置参数**；重置 `auth.password_hash`、置 `auth.must_change_password = true`、清零失败计数与锁定、`RevokeAll` 撤销全部会话、作废全部未消费 challenge（`UPDATE auth_challenges SET consumed_at = now() WHERE consumed_at IS NULL`）、写审计 `auth.password_reset_cli`（Username = `"system"`）。
  - `diting setup-token [--generate]`：**行为与键名不变**（`auth.setup_token` 仍在 `system_settings`），仅适配 `Set` 的新签名。
  - `diting mcp-token`：`CreateToken` 调用去掉 `createdBy`；删除 `resolveTokenOwner`（`cmdtoken.go:225`）及其调用点。

- [ ] **Step 1: 写失败测试**

`cmd/diting/admin_test.go`：`TestAdminResetPassword_NoUsernameArg` —— 以 `reset-password`（无用户名）调用命令处理函数，断言返回成功、`auth.password_hash` 已变更、`auth.must_change_password` 为 true、`auth_challenges` 全部被标记消费。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./cmd/diting/ -run TestAdminResetPassword -v`
Expected: FAIL —— 编译错误（签名不匹配）或断言失败。

- [ ] **Step 3: 改 `cmd/diting/admin.go`**

- `runAdminResetPassword` 去掉 `username` 参数与其查找逻辑；改为直接写 `auth.*` 键。
- 原 `:170`（撤销会话）与 `:174`（作废 challenge）改为无条件。
- 原 `:303` 的 `svc.Set(ctx, settings.KeySetupToken, raw, true, nil)` 改为 `svc.Set(ctx, settings.KeySetupToken, raw, true)`。
- 原 `:236`/`:271` 读 setup token 的代码不变（`KeySetupToken` 常量名不变）。
- 命令用法文本（help）里删掉 `<username>`，改成「重置单用户密码」。

- [ ] **Step 4: 改 `cmd/diting/cmdtoken.go`**

删除 `resolveTokenOwner`（`:225`）函数与调用；`CreateToken` 调用去掉 `createdBy` 参数。

- [ ] **Step 5: 改 `cmd/diting/serve.go`**

- `bootstrapSetupToken`（`:169`）：把「是否已初始化」的判据从 `SELECT count(*) FROM users` 改成读 `settings` 的 `auth.password_hash`（存在且非 JSON null 即视为已初始化）。
- `appVersion`（`:32`）改为 `v0.4.0`。
- 构造 `Limiter` 时传入 `settings.Service`（Task 3 的 `NewLimiter(pool, svc)`）。

- [ ] **Step 6: 跑测试确认通过**

Run: `go test ./cmd/diting/ -v && go build ./... && go vet ./...`
Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add cmd/diting
git commit -m "feat(cli): 单用户模式下重置密码与初始化令牌适配"
```

---

### Task 7: 收尾迁移 0007 —— 删列删表

**Files:**
- Create: `internal/store/migrations/0008_drop_users.sql`
- Create: `docs/db/2026-12-05-v0.4.0-drop-users.sql`
- Modify: `internal/store/migrate_test.go`

**Interfaces:**
- Consumes: Task 1 的 0006；Task 3–6 已把全部 Go 代码改成不引用 `users` / `user_id` / `created_by` / `updated_by`。
- Produces: 数据库中不再存在 `users`、`user_passkeys`、`user_recovery_codes` 三张表，以及 `sessions.user_id`、`auth_challenges.user_id`、`mcp_tokens.created_by`、`export_templates.created_by`、`system_settings.updated_by`、`audit_logs.user_id` 六列。

- [ ] **Step 1: 写失败测试**

`internal/store/migrate_test.go` 新增 `TestMigrate_SingleUserDropsUserTables`：`Migrate(ctx, pool)` 后断言
`to_regclass('public.users') IS NULL`、`to_regclass('public.user_passkeys') IS NULL`、`to_regclass('public.user_recovery_codes') IS NULL`；
断言 `information_schema.columns` 中 `sessions`/`auth_challenges` 不再有 `user_id`，`mcp_tokens`/`export_templates` 不再有 `created_by`，`system_settings` 不再有 `updated_by`，`audit_logs` 不再有 `user_id`；
断言 `audit_logs` 仍有 `username` 列，`system_settings` 仍有 Task 1 新增的 7 列。

同时把 `TestMigrate_AuthTableColumns`（:39）与 `TestMigrate_CreatesAuthTables`（:17）里对 `users` 表的断言改为「表不存在」，并在 `TestMigrate_CreatesEtlAndSettingsTables`（:195）里补 `system_settings` 新列断言。

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/store/ -run 'TestMigrate_SingleUserDropsUserTables|TestMigrate_AuthTableColumns' -v`
Expected: FAIL —— `users` 表仍存在。

- [ ] **Step 3: 写 `internal/store/migrations/0008_drop_users.sql`**

```sql
-- 0008_drop_users.sql
-- 单用户模式收尾：删除全部指向 users 的外键列，并删除用户相关表。
-- 前置条件：0006 已把 users / user_passkeys / user_recovery_codes 的数据搬进 system_settings，
-- 且应用代码已不再读写这些表与列。

ALTER TABLE sessions         DROP COLUMN IF EXISTS user_id;
ALTER TABLE auth_challenges  DROP COLUMN IF EXISTS user_id;
ALTER TABLE mcp_tokens       DROP COLUMN IF EXISTS created_by;
ALTER TABLE export_templates DROP COLUMN IF EXISTS created_by;
ALTER TABLE system_settings  DROP COLUMN IF EXISTS updated_by;
ALTER TABLE audit_logs       DROP COLUMN IF EXISTS user_id;

DROP TABLE IF EXISTS user_passkeys;
DROP TABLE IF EXISTS user_recovery_codes;
DROP TABLE IF EXISTS users;
```

（`idx_sessions_user`、`idx_audit_logs_user_time` 这两个索引随列删除自动消失，不需要额外语句。）

- [ ] **Step 4: 写 `docs/db/2026-12-05-v0.4.0-drop-users.sql`**

内容与 0007 一致，首行 `SET search_path TO public;`，可重复执行。

- [ ] **Step 5: 把新脚本加进两个 docs 脚本清单**

`TestDocsDbScripts_MatchMigrations`（:806-812）与 `TestMigrate_CoexistsWithDocsScripts`（:904+）的 `scripts` 切片末尾追加 `"../../docs/db/2026-12-05-v0.4.0-drop-users.sql",`。

- [ ] **Step 6: 跑测试确认通过**

Run: `go test ./internal/store/ -v`
Expected: PASS。若 `TestDocsDbScripts_MatchMigrations` 报结构差异，改 **docs 脚本**使其与迁移一致。

- [ ] **Step 7: 跑全量测试**

Run: `make test`
Expected: PASS。

- [ ] **Step 8: 提交**

```bash
git add internal/store/migrations/0008_drop_users.sql docs/db/2026-12-05-v0.4.0-drop-users.sql internal/store/migrate_test.go
git commit -m "feat(db): 删除 users 及用户外键列，完成单用户模式收尾"
```

---

### Task 8: 前端 —— 初始化页、登录页、设置页、去掉用户管理

**Files:**
- Create: `web/app/setup/page.tsx`
- Delete: `web/app/(app)/admin/users/page.tsx`
- Modify: `web/app/login/page.tsx`、`web/app/(app)/profile/page.tsx`、`web/app/(app)/admin/settings/page.tsx`、`web/app/(app)/admin/{audit,etl,tokens}/page.tsx`、`web/components/app-shell.tsx`、`web/components/protected.tsx`、`web/lib/types.ts`

**Interfaces:**
- Consumes: Task 5 的接口（`POST /setup`、`POST /auth/login`、`GET /auth/me`、`GET /settings`）。
- Produces:
  - `web/lib/types.ts`：`SessionUser = { username: string; display_name: string; must_change_password: boolean; otp_enabled: boolean; passkey_count: number; last_login_at: string | null; created_at: string }`（**删 `role`**）；删 `UserListResponse` / `CreateUserPayload` / `UpdateUserPayload` / `ResetPasswordResponse` / `SetupPayload`；新增 `SettingsItem = { key: string; name: string; description: string; group: string; value_type: 'string'|'number'|'bool'|'json'; value: unknown; default_value: unknown; is_secret: boolean; is_readonly: boolean; sort_order: number; configured?: boolean; hint?: string }` 与 `SettingsListResponse = { items: SettingsItem[] }`。
  - `web/components/protected.tsx`：**删除 `adminOnly` 属性**及其判断（原 `:35`）。
  - `web/components/app-shell.tsx`：删除「用户管理」导航项（原 `:35`）、删除 `adminOnly` 过滤（原 `:48`）、删除角色徽章（原 `:102`）。
  - `web/app/login/page.tsx`：无用户名输入框；显示名固定显示 `DiTing`；请求体 `{ password }`；支持二因子第二步（当前先按 501 提示处理）。
  - `web/app/setup/page.tsx`：初始化表单（显示名、密码、初始化令牌），提交 `POST /api/v1/setup`。
  - `web/app/(app)/admin/settings/page.tsx`：按 `GET /settings` 返回的元数据自动渲染。

- [ ] **Step 1: 改 `web/lib/types.ts`**

按 Interfaces 调整类型；删除用户相关类型。`pnpm -C web typecheck` 必须通过（这一步会暴露所有引用旧类型的地方）。

- [ ] **Step 2: 跑类型检查确认失败**

Run: `cd web && pnpm typecheck`
Expected: FAIL —— 报 `role` / `UserListResponse` 等不存在或类型不匹配。

- [ ] **Step 3: 改 `web/components/protected.tsx` 与 `web/components/app-shell.tsx`**

按 Interfaces 删除 `adminOnly` 相关逻辑；`app-shell.tsx` 的用户名显示改为 `user.display_name || user.username || 'DiTing'`。

- [ ] **Step 4: 改 `web/app/login/page.tsx`**

- 删除用户名输入框与其 state；表单顶部显示「DiTing」。
- 提交体改为 `{ password }`；密码为空时禁用提交。
- 错误处理：后端返回 `setup_not_configured` 时，顶部渲染提示条「系统尚未初始化」+ 指向 `/setup` 的链接。
- 保留现有 Tab 结构与二次因子 UI，但接到新的接口形状上（`need_second_factor` 为真时切到第二步；第二步的三个接口本轮返回 501，前端展示「该功能尚未实现」提示即可）。
- 删掉「用户名」相关的文案与 placeholder。

- [ ] **Step 5: 新建 `web/app/setup/page.tsx`**

- 一个表单：显示名（默认 `DiTing`）、密码、确认密码、初始化令牌。
- 提交 `POST /api/v1/setup`，body `{ password, display_name, bootstrap_token }`；成功后 `router.push('/profile')`。
- 错误处理：409 `setup_already_completed` → 提示「系统已初始化，请直接登录」并给 `/login` 链接。

- [ ] **Step 6: 改 `web/app/(app)/profile/page.tsx`**

- 删除 `user.email` 渲染（原 `:106`）与角色徽章（原 `:111`）；显示名固定 `DiTing`。
- 改密表单保持不变（请求体已是 `{current_password, new_password}`）。
- OTP / Passkey / 恢复码区块保留占位提示，标注「二次认证将在后续版本开放」。

- [ ] **Step 7: 改 `web/app/(app)/admin/settings/page.tsx` 自动渲染**

- 拉 `GET /api/v1/settings`，按 `group` 分区渲染；按 `value_type` 选控件：`string` → 单行输入、`number` → 数字输入、`bool` → 开关、`json` → 多行文本框（按 JSON 解析与序列化）。
- `is_secret` 的项：只提供输入框（不回填原值），留空表示不修改；下方显示「已配置（…hint）」。
- `is_readonly` 的项：禁用输入并加说明文字。
- 保存时提交 `PUT /api/v1/settings`（本轮后端尚未实现该接口，界面上的保存按钮置灰并注明「保存接口待接入」）。

- [ ] **Step 8: 改 5 个 admin 页去掉 `adminOnly`**

`web/app/(app)/admin/{audit,etl,tokens,settings}/page.tsx` 与 `web/app/(app)/admin/page.tsx`（若存在）：`<Protected adminOnly>` → `<Protected>`；删除 `web/app/(app)/admin/users/page.tsx`。

- [ ] **Step 9: 跑前端检查确认通过**

Run: `cd web && pnpm check`
Expected: PASS（`check:radix` + `lint` + `typecheck` + `build` 全绿）。

- [ ] **Step 10: 提交**

```bash
git add web
git commit -m "feat(web): 单用户前端——新增初始化页、登录去用户名、设置页按元数据渲染"
```

---

### Task 9: 文档同步、版本号与发布

**Files:**
- Modify: `CHANGELOG.md`、`README.md`、`docs/DiTing-PRD.md`、`docs/web-frontend.md`、`docs/superpowers/specs/2026-12-05-diting-single-user-kv-design.md`
- Create: `docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql`

**Interfaces:**
- Consumes: 前 8 个任务的全部产出。
- Produces: 版本 v0.4.0 的文档、变更日志与回滚脚本。

- [ ] **Step 1: 写回滚脚本 `docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql`**

内容：重建 `users` 表（DDL 抄 `0001_auth.sql` 的原始定义）、把 `system_settings` 的 `auth.*` 键写回一行用户（`display_name` ← `auth.username`、`password_hash` ← `auth.password_hash`、`otp_enabled` ← `auth.otp_enabled`、`failed_login_attempts` ← `auth.failed_login_attempts`、`locked_until` ← `auth.locked_until`、`last_login_at` ← `auth.last_login_at`、`must_change_password` ← `auth.must_change_password`）、把 `auth.passkeys` / `auth.recovery_codes` 的 JSON 还原成行（用 `jsonb_array_elements`）。脚本首行加注释：**只能还原一个用户**。

- [ ] **Step 2: 更新 `CHANGELOG.md`**

在文件顶部新增：

```md
### v0.4.0  2026-12-05
单用户模式重构：系统改为单用户管理，登录只需密码，并新增初始化流程。
1. 添加了什么功能
   - 新增 `/setup` 初始化页与 `POST /api/v1/setup` 接口，首次部署可直接设置显示名（默认 DiTing）与密码
   - 新增二次认证（OTP）与 Passkey 的存储位与接口骨架（`auth.otp_secret`、`auth.passkeys`、`auth.recovery_codes`）
   - `system_settings` 扩展为通用 KV 表：新增名称、类型、默认值、说明、分组、只读、排序七列与分组索引，并新增 `GET/PUT /api/v1/settings` 元数据驱动的设置界面
2. 修复了什么问题
   - 修复用户表与配置表两套状态并存导致的配置分散问题，全部系统状态统一收敛到一张 KV 表
3. 修改或优化了那些东西
   - 删除 `users`、`user_passkeys`、`user_recovery_codes` 三张表与用户管理接口/页面，改为单用户模式
   - 会话、认证挑战、MCP 令牌、导出模板、审计日志去掉用户外键；审计日志新增 `username` 字段
   - 登录接口不再需要用户名；`diting admin reset-password` 不再接受用户名参数
```

- [ ] **Step 3: 更新 `README.md`**

把「创建管理员账号」的部署说明改为单用户流程（访问 `/setup` 或用 `diting setup-token`）；`diting admin reset-password` 用法去掉用户名参数；补一句「本系统为单用户模式，显示名默认 DiTing」。

- [ ] **Step 4: 更新 `docs/DiTing-PRD.md`**

第 5 节（账号与权限）改写为单用户模式；删除或改写所有涉及「多用户」「角色」「用户管理」的条目。

- [ ] **Step 5: 更新 `docs/web-frontend.md`**

页面清单：删 `/admin/users`，加 `/setup`；接口对应关系表按 spec §8 的接口表更新，并标注哪些接口本轮返回 501。

- [ ] **Step 6: 回写设计文档与 spec 一致化**

`docs/superpowers/specs/2026-12-05-diting-single-user-kv-design.md` 需要同步三处与本计划不同的细节：

1. §5.5：迁移由一个 0006 拆为 **0006（扩容：扩列 + 数据搬迁）** 与 **0007（收尾：删列删表）** 两个文件，并说明拆分理由（扩容期旧二进制仍可运行，收尾期要求代码已去用户化），两者的 docs/db 脚本一一对应。
2. §5.2/§5.5：元数据的**唯一来源是 `internal/settings/catalog.go`**，迁移 SQL 不再播种元数据（只做基础回填），由 `settings.EnsureCatalog` 在应用启动时同步；SQL 与 Go 双份 catalog 的漂移风险因此消除。
3. §13：补 `internal/auth/passkey.go`、`internal/auth/recovery.go` 两个新文件与 `docs/db/2026-12-05-v0.4.0-drop-users.sql`、`docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql` 两个新脚本。

- [ ] **Step 7: 全量验证**

Run: `make lint && make test && cd web && pnpm check`
Expected: 全部通过（gofmt 无未格式化文件、`go vet` 无告警、`go test ./...` 全绿、前端四件套全绿）。

- [ ] **Step 8: 提交并打标签**

```bash
git add -A
git commit -m "docs: 同步 v0.4.0 变更日志、部署文档与设计文档"
git tag -a v0.4.0 -m "v0.4.0 单用户模式与通用 KV 存储"
```

推送远程由用户确认后执行（`git push && git push --tags`）。

---

## 自审记录

- **Spec 覆盖**：spec §5.1–5.5（数据模型与迁移）→ Task 1、2、7；§6.1（settings 包）→ Task 2；§6.2（auth）→ Task 3；§6.3（api）→ Task 5；§6.4（CLI）→ Task 6；§6.5（审计/MCP）→ Task 4；§7（认证流程与初始化入口）→ Task 5、8；§8（接口表）→ Task 5、8；§9（前端）→ Task 8；§10（文档同步）→ Task 9；§11（版本号）→ Task 9；§12（测试）→ 各任务步骤；§13（文件清单）→ 全部任务。
- **Review Focus 覆盖**：第 1 条（未初始化提示）→ Task 5 `TestLogin_NotConfigured_ReturnsSetupNotConfigured` + Task 8 登录页提示；第 2 条（重复初始化 409）→ Task 5 `TestSetup_AlreadyCompleted_Returns409`；第 3 条（5 次锁定 / 成功后清零）→ Task 3 `TestLimiter_*` + Task 5 `TestLogin_LockedAccount_Rejected`、`TestLogin_Success_ResetsFailureCounter`；第 4 条（未设置 vs 空串）→ Task 2 `TestGetString_UnsetVsEmpty`、`TestGetBoolAndGetInt`；第 5 条（旧密文仍可解密 + 不回显明文）→ Task 1 `TestMigrate_SingleUserMovesUserData`（密码哈希逐字符相等）+ Task 2 `TestEnsureCatalog_DoesNotOverwriteIsSecret`、`TestItems_SecretValueRedacted`。
- **与 spec 的有意偏差**（已写进 Task 9 Step 6 回写文档）：迁移拆成 0006/0007 两步；元数据唯一来源改为 `catalog.go` + `EnsureCatalog`，SQL 不再播种元数据。
- **类型一致性**：`settings.Service` 方法名在 Task 2 定义，Task 3/5/6 使用；`SessionManager.Create(ctx, level, ip, ua)` 与 `RevokeAll` / `RevokeAllExcept` 在 Task 3 定义，Task 5/6 使用；`audit.Event.Username` 在 Task 4 定义，Task 5/6 使用；`PasskeyCredential` / `RecoveryCode` 在 Task 3 定义，Task 5 引用。
