# 谛听（DiTing）单用户模式与通用 KV 存储设计

- 日期：2026-12-05
- 状态：待评审（已过两轮 builder check 与一次表名确认，修正记录见 §14）
- 取代：`docs/superpowers/specs/2026-12-04-diting-design.md` 中与多用户相关的部分（§6.1、§6.8、§7、§9、§12 及附录 A 的同步项）
- 影响版本：**v0.5.0**（次版本号：整模块重构；原定 v0.4.0，因与 M2 向量能力合并发布而顺延，见 §15）
- **承载 KV 语义的表：`system_settings`（沿用现有表，原地扩列，不新建表、不搬数据）**

---

## 1. 意图与背景

谛听目前的认证模型是**多用户**：`users` 表存账号、角色、密码哈希、OTP 状态、限流计数，`sessions` / `auth_challenges` / `user_passkeys` / `user_recovery_codes` / `mcp_tokens` / `audit_logs` / `system_settings` / `export_templates` 八张表通过 `users(id)` 外键挂在账号体系上；后端有用户管理接口与 `diting admin reset-password <username>` 破窗命令；前端有用户列表、创建、改角色、停用、重置密码的完整管理页。

但谛听的实际部署形态是**单机单管理员**：一个运维人员独占一台机器上的这套系统。多用户管理带来的复杂度（角色、账号禁用、他人密码重置、临时密码分发）在真实使用中从未被需要，反而让「忘记密码」这件事多了一条需要人肉分发的链路。

同时，系统里的配置项散落在两处语义重叠的地方：`system_settings`（key/value JSONB + is_secret）存 embedding/rerank/etl 等配置，`users` 的一堆列存认证状态。两套机制、两套读写路径、两处缓存策略。

本设计把系统收敛为：

1. **单用户模式**——系统只有一个内置用户，显示名固定 `DiTing`，登录只需要密码；二次认证（TOTP）与 Passkey 是可选的加强手段，不是必选项。
2. **一张通用 KV 表 `system_settings`**——系统的所有可变状态都落在这一张表里。这张表**就是现有的 `system_settings`**，本轮给它补上名称、说明、默认值、类型、分组等元数据列，并把它从「只存配置」升级为「存系统全部可变状态」；后台据此自动渲染出设置界面与认证配置，不需要为每个键写一份专用代码。

> **为什么沿用 `system_settings` 而不是新建 `sys_kv`（2026-12-05 用户确认）**：
> 1. **零重命名、零搬迁**——表已存在，只需 `ALTER TABLE` 扩列；新建表则要「建表 → 搬数据 → 删表」，多出一次数据搬运与一次删表失败风险。
> 2. **命名一致**——项目现有表都是朴素名词（`users`、`sessions`、`audit_logs`、`mcp_tokens`、`export_templates`），`sys_` 前缀是孤例，且缩写不易读。
> 3. **密文格式零变更**——`value` 列保持 `JSONB`、敏感项保持现有 `{"enc":true,"data":"<base64(nonce‖ciphertext)>"}` 信封，现有密文原样可读，连「换信封」都不需要（见 §4.3）。
> 4. **Go 包名不用改**——`internal/settings` 与表名对应，无需整包搬家。

---

## 2. 目标 / 非目标 / 反目标

### 目标

- G1：删除 `users` 表与整套用户管理功能（接口、页面、CLI 参数、审计动作、前端角色判断）。
- G2：登录表单只要密码；系统内部只有一个身份，显示名默认 `DiTing`。
- G3：密码哈希、TOTP 密钥与开关、Passkey 凭据、恢复码、登录失败计数、锁定时间、最后登录时间、初始化令牌，全部存进 `system_settings`。
- G4：`system_settings` 是系统唯一的 KV 表；它自带元数据（名称、说明、默认值、类型、分组、敏感标记、只读标记），可驱动通用设置界面。
- G5：会话、审计、MCP 令牌、导出模板等表去掉用户外键，单用户语义下不再需要「这条记录属于谁」。
- G6：保留已有的安全能力——Argon2id 密码哈希、登录失败限流与账号锁定、CSRF 守卫、会话 Cookie、审计日志、Passkey 的 `sign_count` 克隆检测。

### 非目标

- N1：不实现多用户 / 多租户 / RBAC。需要多账号时另立设计。
- N2：不实现 OAuth / OIDC / LDAP 等外部身份源。
- N3：本轮不实现 OTP 与 Passkey 的**业务接口**——本轮只把存储与数据模型改到位，并预留接口形状（未实现时返回 `501 not_implemented`）。OTP/Passkey 的完整实现属于 M1.5。
- N4：不重写 ETL、检索、MCP 工具层。
- N5：不引入新的第三方依赖（Passkey 库、WebAuthn 库留待 M1.5 再定）。

### 反目标

- A1：不做「保留 `users` 表但只放一行」的方案——那样外键、角色、用户视图对象都还在，等于把两套模型都留着。
- A2：不做「认证数据另开一张表、配置继续留 `system_settings`」——那会留下两张语义重叠的 KV 表，与 G4 冲突。
- A3：不把 `system_settings` 做成万能 JSON 文档表（一个大 key 存所有东西）——元数据必须按键分行，否则界面渲染、类型校验、默认值回落都无从谈起。

---

## 3. 约束

- C1：数据库变更必须同时产出 `internal/store/migrations/` 下的迁移文件与 `docs/db/` 下同名升级脚本（文件名 `年-月-日-v当前版本号-功能名.sql`），两者内容保持一致。
- C2：已发布的迁移文件不得改动（`internal/store/migrate.go:101-106` 按 SHA-256 校验和校验），结构调整一律新增迁移。
- C3：DDL 与数据变更需经用户审核后执行，脚本本身必须幂等（`ADD COLUMN IF NOT EXISTS`、`ON CONFLICT`、`DROP COLUMN IF EXISTS`、`DROP TABLE IF EXISTS`）。
- C4：敏感值（API Key、OTP 种子、初始化令牌）落库前用 AES-GCM 加密，密钥复用 `OTP_ENCRYPTION_KEY`；界面只回显「是否已配置」与末尾提示，绝不回显明文。
- C5：密码哈希算法不变（Argon2id，m=64MiB、t=3、p=4，见 `internal/auth/password.go`），已有哈希继续有效，不需要强制改密。
- C6：限流参数不变（同一账号连续失败 5 次锁 15 分钟；同一 IP 1 小时内失败 20 次冷却 15 分钟）。
- C7：WebAuthn 的 RP ID 必须与浏览器地址栏域名一致；用 IP 访问时 Passkey 不可用（环境变量 `WEBAUTHN_RP_ID` 的既有约束不变）。
- C8：数据库结构变更通过 `dbx` MCP 调试前必须由用户审核。
- C9：迁移必须能在**全新空库**与**已有旧数据的库**上跑通，且重复执行不报错。

---

## 4. 方案取舍（Approaches）

### 4.1 `system_settings` 与「新建 KV 表」的关系

| 方案 | 做法 | 取舍 |
|---|---|---|
| **A（选定）** 沿用 `system_settings` 并扩成通用 KV 表 | 给现有表补元数据列（名称/说明/默认值/类型/分组/只读/排序），认证状态以 `auth.*` 键写入同表；`internal/settings` 包原地扩展 | 真正做到「一个通用 KV 表」；零表名变更、零数据搬迁、密文格式不变，风险最低；代价是设置服务与设置页要跟着改，但两者本来就要为新元数据模型重写 |
| B 新建 `sys_kv` 再合并 | 建新表 → 搬 `system_settings` 数据 → 删旧表 | 同样是一个 KV 表；但多一次全量搬迁（尤其密文要换信封格式）、多一次删表依赖顺序风险，收益只有「表名更像 KV」 |
| C 不合并 | 新表只存认证数据，`system_settings` 保持原样 | 改动面小；但系统里同时存在两张 KV 表，语义重叠，后人必然困惑「这条该存哪」 |
| D 合并成 JSONB 单文档 | 一张表一行，`value` 存整个 JSON 文档 | 读写最简单；但无法按键索引、无法逐项渲染界面、无法给单键设默认值，等于放弃 KV 语义 |

**选 A。** 用户的原始要求是「设计一个比较通用的 kv 存储表」，A 满足该要求；而新建表（B）要额外付出搬迁与信封转换的代价，C 直接违背意图。

### 4.2 Passkey 与恢复码的存储形态

| 方案 | 做法 | 取舍 |
|---|---|---|
| **A（选定）** 存 `system_settings` 的 JSON 值 | `auth.passkeys` / `auth.recovery_codes` 存 JSON 数组，整体读入内存后按 credentialId / code_hash 匹配 | 符合「都存一张 KV 表」的要求；单用户凭据数量少（个位数到十几），整体读写的开销可忽略；`value` 列本来就是 JSONB，落地零格式转换 |
| B 保留独立表 | 保留 `user_passkeys` / `user_recovery_codes`，只去掉 `user_id` 外键 | 结构化查询更顺手；但违背「认证信息全部进 KV 表」的意图，也留下两张半死的表 |

**选 A。** 单用户下凭据数量有天然上限，不存在需要索引查询的规模。

### 4.3 数据搬迁放在 SQL 还是 Go 侧

| 方案 | 做法 | 取舍 |
|---|---|---|
| **A（选定）** 全部放 SQL 迁移 | 密文原样搬运，敏感值只换「行」不换「字节」 | 迁移是一个事务、一份脚本、可重复执行；不依赖 Go 侧额外的启动期钩子 |
| B 敏感项放 Go 侧 backfill | SQL 只做结构，Go 启动时读旧表加密写入 | 多一套启动期逻辑，且删表与 backfill 的先后顺序容易出数据丢失 |

**选 A，而且比原设想简单得多**：`value` 列保持 `JSONB`、敏感项保持现有信封 `{"enc":true,"data":"<base64(nonce‖ciphertext)>"}`（`internal/settings/settings.go:274-310` 的 `gcm.Seal(nonce, nonce, plaintext, nil)`，nonce 前置），**密文格式一个字节都不改**，现有 `embedding.api_key` / `rerank.api_key` / `auth.setup_token` 的密文在迁移后原地可用，`internal/settings` 的加解密代码也一行都不用动。

### 4.4 本轮产出形态

| 方案 | 做法 | 取舍 |
|---|---|---|
| **A（选定）** 先出设计文档，确认后实现 | 本轮交付本文档 + 评审 | 方向确认后再动代码，避免大范围返工 |
| B 直接实现全套 | 迁移 + 后端 + 前端 + 文档一次落地 | 快，但方向若不对，返工面覆盖全部层次 |

**选 A。**

---

## 5. 数据模型

### 5.1 `system_settings` 表（改造后的目标结构）

```sql
-- 改造后的目标结构（由迁移 0006 用 ALTER 达成，不是新建表）
CREATE TABLE IF NOT EXISTS system_settings (
    key            TEXT PRIMARY KEY,                  -- 唯一键，如 auth.password_hash
    name           TEXT NOT NULL DEFAULT '',          -- 显示用名称（界面标题）
    value          JSONB NOT NULL DEFAULT 'null'::jsonb, -- 当前值；JSON null 表示“未设置”
    value_type     TEXT NOT NULL DEFAULT 'string'
                    CHECK (value_type IN ('string', 'number', 'bool', 'json')),
    default_value  JSONB,                             -- 默认值：value 为 JSON null 时生效
    description    TEXT,                              -- 说明
    group_name     TEXT NOT NULL DEFAULT 'system',    -- 分组：auth/embedding/rerank/ai/etl/system
    is_secret      BOOLEAN NOT NULL DEFAULT FALSE,    -- 敏感项：加密存储，界面只回显提示
    is_readonly    BOOLEAN NOT NULL DEFAULT FALSE,    -- 只读项：不允许在界面修改
    sort_order     INT NOT NULL DEFAULT 0,            -- 分组内排序
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_system_settings_group
    ON system_settings(group_name, sort_order, key);
```

与现状的差异只有一处：`value` 从「总是有值」变成「可以是 JSON null」，表示**未设置**。

字段语义约定：

- **key**：全局唯一，命名规则 `分组.小写点分`，如 `auth.password_hash`、`embedding.base_url`。键名即 API 参数名，不再有第二套标识。现有键名已经是这个规则（`embedding.base_url`、`auth.setup_token`），无需改名。
- **name / description**：界面直接展示的标题与说明。「名称（显示用）」「说明」两个需求由此满足。
- **value**：当前值，类型由 JSON 决定（字符串 / 数字 / 布尔 / 对象 / 数组）。**「未设置」用 JSON null 表示**（`value IS NULL` 不出现，因为列是 `NOT NULL`；`jsonb_typeof(value) = 'null'`）。敏感项的值是信封 `{"enc":true,"data":"<base64(nonce‖ciphertext)>"}`。
- **value_type**：决定界面渲染哪种控件（文本框 / 数字框 / 开关 / 多行 JSON）。与 `is_secret` 正交：敏感项仍然可以是 `string`。
- **default_value**：默认值。读取顺序为 `value` → `default_value` → 环境变量（`Effective` 机制保留，用于 embedding/rerank 地址这类既有环境变量兜底）。
- **group_name**：分组，用于界面分区。`auth` 组只读（认证状态由专用接口维护），其余组可编辑。
- **is_readonly**：只读标记。`auth.*` 全部只读——它们由登录/改密/MFA 接口维护，不允许在设置界面直接编辑。
- **sort_order**：组内排序，保证界面顺序稳定。

**敏感值的两种例外**（明确记下来，避免实现时困惑）：

1. `auth.password_hash` 存**明文 Argon2id 哈希**、`is_secret = false`。理由：Argon2id 是单向哈希，库中出现哈希不等于泄露密码；现状 `users.password_hash`（`0001_auth.sql:22`）本就是明文列，迁移时逐字节复制最安全（不存在密钥丢失导致无法登录的风险）。该键 `is_readonly = true`，界面永不显示。
2. `auth.recovery_codes` 存**哈希数组**（SHA-256），非明文，`is_secret = false`。

其余真正需要保密的值（`embedding.api_key`、`rerank.api_key`、`auth.otp_secret`、`auth.setup_token`）一律 `is_secret = true`，值以 AES-GCM 信封存储。

### 5.2 键位清单（catalog）

**键位元数据的唯一来源是代码侧**：`internal/settings/catalog.go` 声明全部键名常量与元数据（名称、说明、类型、是否敏感、是否只读、排序），服务启动时 `settings.EnsureCatalog(ctx)` 把这份目录同步进 `system_settings` 表——已存在的键只更新元数据列，**绝不覆盖 `value`**；缺失的键补一条 `value` 为 JSON null 的记录。**迁移 SQL 不再播种元数据**，避免「SQL 与 Go 两份目录」长期漂移（实施过程中的偏离，见 §14 第 21 条）。下表即 catalog 的内容。**`auth.user_handle` 是本轮新增键（见 §5.3）。**

#### 分组 `auth`（只读）

| key | value_type | 敏感 | 说明 | 默认值 |
|---|---|---|---|---|
| `auth.username` | string | 否 | 系统唯一用户的显示名 | `DiTing` |
| `auth.user_handle` | string | 否 | WebAuthn 用户句柄（base64 的 16 字节），discoverable 登录用它把断言映射回唯一身份 | 空（初始化时生成） |
| `auth.password_hash` | string | 否 | Argon2id 密码哈希 | 空（未初始化） |
| `auth.password_updated_at` | string | 否 | 密码最后修改时间（RFC3339） | 空 |
| `auth.must_change_password` | bool | 否 | 初始化后强制改密；改密成功置 false | `false` |
| `auth.failed_login_attempts` | number | 否 | 连续登录失败次数，达 5 次锁定 | `0` |
| `auth.locked_until` | string | 否 | 锁定截止时间（RFC3339），空表示未锁定 | 空 |
| `auth.last_login_at` | string | 否 | 最后一次登录成功时间（RFC3339） | 空 |
| `auth.otp_enabled` | bool | 否 | 是否启用 TOTP 二次认证 | `false` |
| `auth.otp_secret` | string | **是** | TOTP 密钥（AES-GCM 信封） | 空 |
| `auth.otp_confirmed_at` | string | 否 | TOTP 扫码确认时间 | 空 |
| `auth.passkeys` | json | 否 | Passkey 凭据数组（见 §5.3） | `[]` |
| `auth.recovery_codes` | json | 否 | 恢复码哈希数组（见 §5.3） | `[]` |
| `auth.setup_token` | string | **是** | 初始化令牌（**已存在于本表，键名不变**） | 空 |

#### 分组 `embedding` / `rerank` / `etl` / `ai`（可编辑）

**已存在于本表**，键名与值都不变，本轮只补齐元数据：

| key | value_type | 敏感 | 说明 | 默认值 |
|---|---|---|---|---|
| `embedding.base_url` | string | 否 | Embedding 服务地址 | 空 |
| `embedding.api_key` | string | **是** | Embedding API Key | 空 |
| `embedding.model` | string | 否 | Embedding 模型名 | 空 |
| `embedding.dim` | number | 否 | 向量维度 | 空 |
| `embedding.timeout` | number | 否 | Embedding 超时（秒） | 空 |
| `rerank.base_url` | string | 否 | Rerank 服务地址 | 空 |
| `rerank.api_key` | string | **是** | Rerank API Key | 空 |
| `rerank.model` | string | 否 | Rerank 模型名 | 空 |
| `rerank.timeout` | number | 否 | Rerank 超时（秒） | 空 |
| `ai.proxy` | string | 否 | AI 增强请求代理 | 空 |
| `etl.sync_interval` | number | 否 | 同步周期（秒） | 空 |
| `etl.user_agent` | string | 否 | 抓取 User-Agent | 空 |
| `etl.proxy` | string | 否 | 抓取代理 | 空 |
| `etl.avd_enabled` | bool | 否 | 是否启用 AVD 源 | `false` |
| `etl.avd_crawl_interval` | number | 否 | AVD 抓取周期（秒） | 空 |

### 5.3 JSON 值的内部结构

`auth.passkeys`（`value` 列直接存这个数组）：

```json
[
  {
    "id": "uuid",
    "credential_id": "base64",
    "user_handle": "base64",
    "public_key": "base64",
    "algorithm": -7,
    "aaguid": "string",
    "sign_count": 0,
    "transports": ["internal", "hybrid"],
    "name": "MacBook Pro",
    "created_at": "RFC3339",
    "last_used_at": null
  }
]
```

`auth.recovery_codes`：

```json
[{"code_hash": "sha256-hex", "created_at": "RFC3339", "used_at": null}]
```

约定：

- **user_handle**：单用户下不再等于 `users.id`（那张表要删了），改为系统自己持有的一个固定 16 字节随机值，存于 `auth.user_handle`（base64）。首次初始化时生成；迁移场景下用第一个 admin 的 `users.id` 的 16 字节（`decode(replace(id::text,'-',''),'hex')`）沿用，保证已有 Passkey 仍可登录。WebAuthn 的 discoverable 登录必须靠它把断言映射回唯一身份。
- `credential_id` 与 `public_key` 用 base64 存储（原为 `BYTEA`），JSON 化时统一走 base64，不引入二进制转义。
- Passkey 私钥不落库——WebAuthn 私钥在认证器内部，服务端只存公钥。

### 5.4 表结构变化

| 现有表 | 变化 |
|---|---|
| `users` | **删除**。数据（密码哈希、OTP 开关、限流计数、锁定时间、最后登录时间、显示名）迁入 `system_settings` 的 `auth.*` 键 |
| `user_passkeys` | **删除**。数据迁入 `system_settings` 的 `auth.passkeys`（JSON 数组） |
| `user_recovery_codes` | **删除**。数据迁入 `system_settings` 的 `auth.recovery_codes`（JSON 数组） |
| `system_settings` | **保留并扩列**。新增 `name` / `value_type` / `default_value` / `description` / `group_name` / `is_readonly` / `sort_order` 七列；删除 `updated_by`（外键指向即将删除的 `users`）；`key` / `value` / `is_secret` / `updated_at` 四列不动 |
| `sessions` | **保留 `user_id` 列但摘掉外键约束**（实施偏离，见 §5.5 第 7 步与 §14 第 23 条）：历史迁移 `0001_auth.sql:46` 在该列上建了部分索引 `idx_sessions_user`，已发布的迁移不可修改，删列会让重放 0001 失败。列恒为 NULL。其余字段（`token_hash` / `auth_level` / `ip` / `user_agent` / 过期与撤销时间）不变。`auth_level` 取值收敛为 `password` / `password+otp` / `password+passkey` / `passkey` / `recovery` |
| `auth_challenges` | 删列 `user_id`（无索引依赖，可安全删除）；`kind` 取值不变（`login_otp` / `login_passkey` / `login_recovery` / `passkey_register` / `passkey_delete` / `passkey_reauth`） |
| `audit_logs` | **保留 `user_id` 列但摘掉外键约束**（同上，`0001_auth.sql:108` 的 `idx_audit_logs_user_time` 建在该列上），同时新增 `username TEXT NOT NULL DEFAULT 'DiTing'`（系统触发的事件记 `'system'`）；`action` / `detail` / `ip` / `created_at` 不变，索引 `idx_audit_logs_user_time` 保留，另建 `idx_audit_logs_username_time` |
| `mcp_tokens` | 删列 `created_by`（`UUID NOT NULL REFERENCES users(id)`，单用户下令牌天然属于本机） |
| `export_templates` | 删列 `created_by`（`UUID REFERENCES users(id) ON DELETE SET NULL`） |

> 删列顺序有硬约束：`mcp_tokens.created_by` 是 `NOT NULL` 外键，`sessions.user_id` 是 `ON DELETE CASCADE` 外键，`system_settings.updated_by` / `export_templates.created_by` / `audit_logs.user_id` 是 `ON DELETE SET NULL` 外键。**必须先 DROP COLUMN 再 DROP TABLE users**，否则报 `cannot drop table users because other objects depend on it`。

### 5.5 迁移文件

**拆成两个迁移文件**（实施时的偏离，见 §14 第 21、22 条）：

| 迁移 | 对应升级脚本 | 职责 |
| --- | --- | --- |
| `internal/store/migrations/0007_single_user_settings.sql` | `docs/db/2026-12-05-v0.4.0-single-user-settings.sql` | 扩列 + 回填既有行元数据 + 搬迁 `users` / `user_passkeys` / `user_recovery_codes` 到 `auth.*` 键 + `audit_logs` 加 `username` 列并回填 |
| `internal/store/migrations/0008_drop_users.sql` | `docs/db/2026-12-05-v0.4.0-drop-users.sql` | 删掉指向用户表的外键列与外键约束 + 删除三张用户表 |

编号说明：本分支原计划的 0006 与另一分支（`feat/m1-backend`）的 `0006_search_covering_indexes.sql` 撞号，迁移版本号取「文件名去掉 `.sql`」，同号不同名不冲突，但为了避免执行顺序上的歧义，本分支顺延为 0007 / 0008。

迁移器（`internal/store/migrate.go:99-111`）按版本升序逐个执行，每个迁移在独立事务中完成（`applyMigration`，`migrate.go:204-224`），因此下面所有步骤天然是一个事务。

**执行顺序（0007）**

1. **扩列 + 索引**（全部幂等）：
   ```sql
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS name TEXT NOT NULL DEFAULT '';
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS value_type TEXT NOT NULL DEFAULT 'string'
       CHECK (value_type IN ('string','number','bool','json'));
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS default_value JSONB;
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS description TEXT;
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS group_name TEXT NOT NULL DEFAULT 'system';
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS is_readonly BOOLEAN NOT NULL DEFAULT FALSE;
   ALTER TABLE system_settings ADD COLUMN IF NOT EXISTS sort_order INT NOT NULL DEFAULT 0;
   CREATE INDEX IF NOT EXISTS idx_system_settings_group ON system_settings(group_name, sort_order, key);
   ```
   `value` 列本身不改类型（保持 `JSONB NOT NULL`），「未设置」用 JSON null 表达。
2. **回填既有行的元数据**（只影响迁移前已存在的行；此时表里只有旧的 embedding/rerank/etl/ai/auth.setup_token 键）：
   ```sql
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
           WHEN 'string' THEN 'string'
           WHEN 'number' THEN 'number'
           WHEN 'boolean' THEN 'bool'
           ELSE 'json' END
   WHERE name = '';
   ```
   `name` 先用 key 占位，正式名称由 `settings.EnsureCatalog` 在启动时覆盖（见 §5.2）。
3. **播种 catalog 元数据**：**本步骤取消**——元数据改由 `internal/settings/catalog.go` + `settings.EnsureCatalog` 在服务启动时同步（§5.2、§14 第 21 条）。迁移 SQL 不再插入 catalog 行。

（历史版本此处是一段 `INSERT ... ON CONFLICT (key) DO UPDATE` 的播种 SQL，只更新元数据列、绝不碰 `value`；实施时按 §5.2 改为由代码侧目录统一负责，迁移里不再重复。）
4. **搬迁 `users`（非敏感列，SQL 可做）**：取「第一个 admin」——`SELECT ... FROM users WHERE role = 'admin' AND is_active ORDER BY created_at LIMIT 1`；若一个 admin 都没有，退化为 `ORDER BY created_at LIMIT 1` 的最早用户（保证不丢凭据）。逐项写入对应 `auth.*` 键（`value` 列是 JSONB，用 `to_jsonb(...)` 包一层）：
   - `display_name`（为空时用 `username`）→ `auth.username`
   - `password_hash` → `auth.password_hash`（**明文复制**，见 §5.1 说明）
   - `updated_at` → `auth.password_updated_at`（RFC3339 文本）
   - `must_change_password` → `auth.must_change_password`
   - `failed_login_attempts` → `auth.failed_login_attempts`
   - `locked_until` → `auth.locked_until`（NULL → JSON null）
   - `last_login_at` → `auth.last_login_at`（NULL → JSON null）
   - `otp_enabled` → `auth.otp_enabled`
   - `otp_confirmed_at` → `auth.otp_confirmed_at`（NULL → JSON null）
   - `id` 的 16 字节 → `auth.user_handle`（`to_jsonb(encode(decode(replace(id::text,'-',''),'hex'),'base64'))`）
   - `otp_secret_encrypted`（`BYTEA`）→ `auth.otp_secret`：`jsonb_build_object('enc', true, 'data', encode(otp_secret_encrypted,'base64'))`。**注意**：当前代码里**没有任何写入路径**（OTP 尚未实现），该列恒为 NULL，此步是完备性兜底；且其字节布局从未被验证过，若真出现非空值，用户可在设置页重新绑定 OTP。
   - 写入一律 `ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`，且带 `WHERE` 条件保证源值非空时才覆盖。
5. **搬迁 `user_passkeys` / `user_recovery_codes`（JSON 聚合，SQL 可做）**：
   - `auth.passkeys` = `jsonb_agg(jsonb_build_object('id', p.id::text, 'credential_id', encode(p.credential_id,'base64'), 'user_handle', encode(p.user_handle,'base64'), 'public_key', encode(p.public_key,'base64'), 'algorithm', p.algorithm, 'aaguid', p.aaguid, 'sign_count', p.sign_count, 'transports', to_jsonb(p.transports), 'name', p.name, 'created_at', p.created_at::text, 'last_used_at', p.last_used_at::text))`，空集合写 `'[]'::jsonb`。
   - `auth.recovery_codes` = `jsonb_agg(jsonb_build_object('code_hash', code_hash, 'created_at', created_at::text, 'used_at', used_at::text))`，空集合写 `'[]'::jsonb`。
6. **改 `audit_logs`**：先 `ADD COLUMN IF NOT EXISTS username TEXT NOT NULL DEFAULT 'DiTing'`，再 `UPDATE audit_logs SET username = 'system' WHERE user_id IS NULL`（系统触发的行），再 `UPDATE audit_logs a SET username = COALESCE(u.username, 'DiTing') FROM users u WHERE u.id = a.user_id`（在删 `users` 之前回填），最后建 `CREATE INDEX IF NOT EXISTS idx_audit_logs_username_time ON audit_logs(username, created_at DESC)`。
7. **删列 / 删表（放在 0008 收尾迁移里做）**：
   删四列（这几列没有任何索引依赖，可安全删除）：
   ```sql
   ALTER TABLE auth_challenges  DROP COLUMN IF EXISTS user_id;
   ALTER TABLE mcp_tokens       DROP COLUMN IF EXISTS created_by;
   ALTER TABLE export_templates DROP COLUMN IF EXISTS created_by;
   ALTER TABLE system_settings  DROP COLUMN IF EXISTS updated_by;
   ```
   摘两个外键约束（**列保留**，见下方说明）：
   ```sql
   ALTER TABLE sessions  DROP CONSTRAINT IF EXISTS sessions_user_id_fkey;
   ALTER TABLE audit_logs DROP CONSTRAINT IF EXISTS audit_logs_user_id_fkey;
   ```
   删三张表（放最后）：
   ```sql
   DROP TABLE IF EXISTS user_passkeys;
   DROP TABLE IF EXISTS user_recovery_codes;
   DROP TABLE IF EXISTS users;
   ```

> **`sessions.user_id` 与 `audit_logs.user_id` 两列保留不删**（实施时的偏离，见 §14 第 23 条）：历史迁移 `0001_auth.sql:46` 与 `:108` 分别在这两列上建了 `idx_sessions_user`、`idx_audit_logs_user_time` 索引，而已发布的迁移**不可修改**（迁移器按校验和校验，`migrate.go:99-111`）。若 0008 删掉这两列，docs/db 升级脚本被 DBA 手工执行后再跑 `diting migrate` 时，重放 0001 会因「列不存在」报 `column "user_id" does not exist`。因此本轮只摘掉这两个外键约束，两列保留（单用户模式下恒为 NULL），等将来重写 0001 基线时再一并删除。

> **0008 的破坏性语句必须限定 schema**：迁移执行时连接的 `search_path` 可能是 `"<测试 schema>, public"`，裸表名的 `DROP TABLE IF EXISTS users` 在目标 schema 没有该表时会**沿 search_path 落到 public**，误伤真实应用库。因此 0008 用一个 `DO $$` 块，先从 `pg_class`/`pg_namespace` 反查「当前 search_path 下第一个含 `system_settings` 表的 schema」作为目标，再用 `EXECUTE format('... %I ...', v_schema)` 执行所有删列/删表语句；查不到目标 schema 时 `RAISE NOTICE` 后直接返回。

**对旧表存在性的处理**：第 4–6 步涉及 `users` / `user_passkeys` / `user_recovery_codes`。这些表在跑完 0001/0003 之后总是存在，但迁移脚本仍要用 `to_regclass('users') IS NULL` 做守卫，以便手工执行 `docs/db/` 脚本、或只跑部分迁移的库里不出错。守卫写法：

```sql
DO $$
BEGIN
   IF to_regclass('users') IS NULL THEN
      RETURN;
   END IF;
   ...搬迁语句...
END $$;
```

> 守卫里用**不带 schema 前缀**的 `to_regclass('users')`：迁移执行时的 `search_path` 指向目标库（测试库是 `"<测试 schema>, public"`），带 `public.` 前缀反而会固定指向真实应用库。同时迁移正文里不允许出现 `public.` 限定名（`internal/store/migrate_test.go` 的 `TestMigration_NoPublicQualifiedNames` 会守住这条）。

**幂等性**：重复执行时第 4–6 步的 `ON CONFLICT DO UPDATE` 覆盖为同值，0008 的 `IF EXISTS` 保护，元数据由 `EnsureCatalog` 只更新元数据列（不改 `value`）——整体可重复执行。

**回滚**：`docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql`——重建 `users` 表（用 `0001_auth.sql:15-32` 的原始 DDL）、把 `system_settings` 的 `auth.*` 键写回单行用户、把 `auth.passkeys` / `auth.recovery_codes` 从 JSON 还原成行、加回被删的四个外键列与两个外键约束、删掉 v0.4.0 引入的 KV 元数据列与 `audit_logs.username`。**限制：回滚只能还原一个用户**，多用户数据在迁移时已被丢弃。脚本可重复执行（约束用 `pg_constraint` 判断后再加）。

---

## 6. 后端改造

### 6.1 扩展 `internal/settings` 包（不新建包）

`internal/settings` 已经读写 `system_settings`，本轮**原地扩展**，不新建 `internal/kv`：

```go
package settings

// Service 是 system_settings 的读写门面（沿用现有类型）。
func New(pool *pgxpool.Pool, encKey []byte) *Service

// —— 现有能力保留（签名除 Set 外不变）——

// Get 返回键的原始值与是否存在。值为 JSON null 时第二个返回值为 true、值是 nil（表示“未设置”）。
func (s *Service) Get(ctx context.Context, key string) (any, bool, error)
// Set 写入键值。secret 为真时按 AES-GCM 加密后落库。
// ★ 签名去掉 by *uuid.UUID（updated_by 列删除）。
func (s *Service) Set(ctx context.Context, key string, val any, secret bool) error
// All 返回全部键值（敏感项只回显 configured + hint）。
func (s *Service) All(ctx context.Context) (map[string]any, error)
// Effective 依次回落 value → default_value → envDefault。
func (s *Service) Effective(ctx context.Context, key, envDefault string) (string, error)
// Invalidate 清空进程内缓存。
func (s *Service) Invalidate()

// —— 本轮新增 ——

// GetString / GetBool / GetInt / GetJSON 返回类型化值；不存在或为 JSON null 时返回零值与 false。
func (s *Service) GetString(ctx context.Context, key string) (string, bool, error)
func (s *Service) GetBool(ctx context.Context, key string) (bool, bool, error)
func (s *Service) GetInt(ctx context.Context, key string) (int, bool, error)
func (s *Service) GetJSON(ctx context.Context, key string, into any) (bool, error)

// Items 返回全部键的元数据与值（敏感项只回显 configured + hint）；group 非空时只返回该组。
func (s *Service) Items(ctx context.Context, group string) ([]Item, error)
// Delete 删除键。
func (s *Service) Delete(ctx context.Context, key string) error
```

`Item` 结构体含 `Key`、`Name`、`Value`、`ValueType`、`DefaultValue`、`Description`、`Group`、`IsSecret`、`IsReadonly`、`SortOrder`、`UpdatedAt`；敏感项的 `Value` 被替换为 `""` 并另带 `Configured bool` 与 `Hint string`（末尾 4 位提示，沿用 `secretHintLen`）。

行为约定：

- **加密格式不变**：`{"enc":true,"data":"<base64(nonce‖ciphertext)>"}` 信封，密钥复用 `OTP_ENCRYPTION_KEY`（32 字节），nonce 前置布局与现状一致（`gcm.Seal(nonce, nonce, plaintext, nil)`）。`internal/settings/settings.go:255-310` 的 `decode` / `encrypt` / `decrypt` 代码**一行都不用改**。
- **「未设置」的判定**：`value` 列是 `JSONB NOT NULL`，JSON null 存进去后 `json.Unmarshal` 得到 `nil`，因此 `Get` 返回 `(nil, true, nil)` 表示「键存在但未设置」；调用方按 `val == nil` 判断即可。`GetString` / `GetBool` / `GetInt` 对 nil 一律返回零值 + `false`。
- 缓存：进程内 30 秒 TTL（沿用现有 `cacheTTL`），写入后立即失效。`Items` 走 DB 直读（列表变化少，不需要缓存）。
- 写入为 `INSERT ... ON CONFLICT (key) DO UPDATE`，因此播种与业务写入走同一条路径。
- 新增 `internal/settings/catalog.go`：声明全部键名常量（`KeyAuthUsername`、`KeyAuthPasswordHash` 等）与元数据（类型、是否敏感、是否只读、排序），与迁移脚本里的 catalog 一一对应。

### 6.2 `internal/auth` 改造

- `session.go`：
  - `SessionManager.Create(ctx, userID, tokenHash, authLevel, ip, ua, expiresAt)` → 去掉 `userID` 参数。
  - `Resolve` 的 `SELECT id, user_id, auth_level, ...` → 去掉 `user_id`；`Session` 结构体删 `UserID`。
  - `RevokeAllForUser(ctx, userID)`（`session.go:146`）→ 改名 `RevokeAll(ctx)`，SQL 去掉 `WHERE user_id = $1`。
  - `RevokeAllForUserExcept(ctx, userID, keepSessionID)`（`session.go:161`）→ 改名 `RevokeAllExcept(ctx, keepSessionID)`。
- `ratelimit.go`（账号维度改走 KV，IP 维度不变）：
  - `AccountLock(ctx, username string) (bool, time.Time, error)` → `AccountLock(ctx context.Context) (bool, time.Time, error)`，读 `auth.locked_until`。
  - `RecordFailure(ctx, userID *uuid.UUID, username string) error` → `RecordFailure(ctx context.Context) error`，读 `auth.failed_login_attempts`、写 `auth.locked_until`（达到 5 次时写 `now + 15min`）。
  - `Reset(ctx, userID uuid.UUID) error` → `Reset(ctx context.Context) error`，清零 `auth.failed_login_attempts`、清空 `auth.locked_until`。
  - `IPFailures` / `IPBlocked` / `IPBlock`（`ratelimit.go:115-182`）**完全不变**——它们查 `audit_logs` 的 `detail->>'failed'`，与删列无关。
- `password.go`：**不动**（哈希算法与格式不变，见 C5）。
- 新增 `internal/auth/passkey.go`：Passkey 凭据的 JSON 序列化/反序列化与 `sign_count` 克隆检测（新 `sign_count` 不大于旧值时写审计 `auth.passkey_clone_suspected`）。凭据存储在 `auth.passkeys` 的 JSON 值里。
- 新增 `internal/auth/recovery.go`：恢复码生成（8 组一次性）、SHA-256 哈希、匹配与标记已用。

### 6.3 `internal/api` 改造

| 文件 | 变化 |
|---|---|
| `api.go` | 删除 `/users` 路由组（`api.go:102-106`）与 `requireAdmin` 中间件（`api.go:268-281`）；`currentUser` 结构体（`api.go:132-137`）简化为 `{Username, MustChangePassword, OTPEnabled, PasskeyCount}`；`requireAuth`（`api.go:208-241`）不再 `loadUserCtx(sess.UserID)`，改为从 `system_settings` 读 `auth.username` / `auth.must_change_password` / `auth.otp_enabled`；`mustChangePasswordGuard`（`api.go:246-265`）白名单不变；`Deps` 增加 `Settings *settings.Service` |
| `handlers_auth.go` | `handleSetup` 请求体改为 `{password, display_name?, bootstrap_token?}`，不再接收用户名与角色；`handleLogin` 请求体改为 `{password}`，不再接收用户名；`recordLoginFailure` 改调新的限流器签名；新增 `handleLoginOTP`、`handleLoginPasskeyOptions`、`handleLoginPasskeyVerify`、`handleLoginRecovery` 的路由骨架（未实现时返回 `501 not_implemented`，路径与 §8 对齐） |
| `handlers_users.go` | **删除** |
| `users.go` | **删除** |
| `handlers_profile.go` | `handleChangePassword` 改为读写 `system_settings` 的 `auth.password_hash`；`handleResetUserPassword` **删除**（无他人可重置），破窗改由 CLI 承担；`revokeAllForUser`（`handlers_profile.go:199`）与撤销令牌语句（`handlers_profile.go:204`）改为无条件撤销；新增 `handleProfile`（返回当前单用户信息与 MFA 状态）、`handleOTPEnable/Confirm/Disable`、`handlePasskeyList/Register/Delete`、`handleRecoveryCodesRegenerate` 的骨架 |
| `api_test.go`、`smoke_test.go`、`handlers_profile_test.go` | 随实现同步更新 |

`GET /auth/me` 的返回体（新的单用户视图）：

```json
{
  "username": "DiTing",
  "display_name": "DiTing",
  "must_change_password": false,
  "otp_enabled": false,
  "passkey_count": 0,
  "last_login_at": "2026-12-05T12:00:00Z",
  "created_at": "2026-12-05T10:00:00Z"
}
```

### 6.4 CLI 改造

- `diting admin reset-password <用户名> [--allow-remote]` → `diting admin reset-password [--allow-remote]`：不再接受用户名参数（单用户），改为重置 `system_settings` 的 `auth.password_hash`；仍置 `auth.must_change_password = true`、清零失败计数与锁定、撤销全部会话与**全部未消费的 challenge**（`cmd/diting/admin.go:174` 原为 `WHERE user_id = $1`，删列后改为无条件 `WHERE consumed_at IS NULL`）、写审计 `auth.password_reset_cli`。
- `diting setup-token [--generate]`：**表与键名都不变**（`auth.setup_token` 本来就在 `system_settings` 里），只需把 `svc.Set(ctx, settings.KeySetupToken, raw, true, nil)`（`cmd/diting/admin.go:303`）改成新签名 `svc.Set(ctx, settings.KeySetupToken, raw, true)`，命令行为不变。
- `diting mcp-token`：`resolveTokenOwner`（`cmd/diting/cmdtoken.go:225`）删除（`created_by` 列已删），创建令牌时不再解析归属用户。
- `serve.go`：`bootstrapSetupToken`（`cmd/diting/serve.go:169`）的「是否已初始化」判据从 `SELECT count(*) FROM users` 改为「`system_settings` 里 `auth.password_hash` 是否存在且值非 JSON null」；`appVersion`（`serve.go:32`）同步为 `v0.5.0`。

### 6.5 审计

- `internal/audit/recorder.go`：`Event.UserID *uuid.UUID`（`recorder.go:62`）改为 `Username string`；写入语句（`recorder.go:99`）从 `INSERT INTO audit_logs (user_id, ...)` 改为 `INSERT INTO audit_logs (username, ...)`。**口径统一**：用户操作写 `auth.username`（默认 `DiTing`），系统触发（定时同步、迁移、CLI）写 `'system'`——`username` 列 `NOT NULL DEFAULT 'DiTing'`，不留空。
- 动作清单调整：删除 `user.create` / `user.update` / `user.password_reset`；`user.password_reset_cli` 改名 `auth.password_reset_cli`；其余动作名不变。
- `audit_logs` 的查询（若有）按 `username` 过滤（实际只有一个值，过滤维度保留以兼容既有前端占位页）。

---

## 7. 认证与会话（改造后）

**账号来源**

- 首次启动时若无 `SETUP_TOKEN` 环境变量，服务端生成一个初始化令牌存进 `system_settings` 的 `auth.setup_token`（AES-GCM 信封）并打印到日志，之后可用 `diting setup-token` 重新打印（`--generate` 可显式生成）。
- `POST /api/v1/setup` 请求体 `{"password": "...", "display_name": "DiTing", "bootstrap_token": "..."}`：校验令牌 → 若 `auth.password_hash` 已存在且非空则返回 `409 setup_already_completed` → 写入密码哈希、生成 `auth.user_handle`（16 字节随机）、置 `auth.must_change_password = true` → 返回 `{"ok": true, "must_change_password": true}`。**请求体不再有 `username` 与 `role`。**
- 破窗路径唯一：`diting admin reset-password`（本机命令，需要数据库连接）。

**首次部署的入口（新增）**

当前前端没有 `/setup` 页面，登录页也没有初始化分支。本轮补上：

- 新增前端路由 `web/app/setup/page.tsx`：只含「设置显示名 + 设置密码 + 输入初始化令牌」一个表单，提交 `POST /api/v1/setup`；成功后跳 `/profile` 强制改密。
- 登录页在收到 `404 setup_not_configured`（后端在未初始化时对 `/auth/login` 返回该错误码，见 `internal/api/api.go:40` 的 `codeSetupNotConfigured`）时，在表单上方显示「系统尚未初始化」提示与「前往初始化」链接。
- 后端 `POST /setup` 保持公开（`api.go:97` 当前无中间件），并保留「已初始化则 409」的幂等保护。

**登录流程**

1. `POST /api/v1/auth/login {"password": "..."}`。限流不变：账号维度（`auth.failed_login_attempts` 达 5 次锁 15 分钟，成功即清零）、IP 维度（1 小时内 20 次失败冷却 15 分钟）。
2. 密码正确后：
   - `auth.otp_enabled = true` → 创建 `auth_challenges` 记录（`kind = login_otp`），返回 `{"need_second_factor": true, "challenge_id": "...", "available_factors": ["otp", "passkey", "recovery"]}`，**此时尚未建立会话**；
   - 否则直接建立会话，`auth_level = password`。
3. 二次因子：`POST /auth/login/otp`（`challenge_id` + 6 位 TOTP）、`POST /auth/login/passkey/options` + `POST /auth/login/passkey/verify`、`POST /auth/login/recovery`。通过后建立会话，`auth_level` 记录实际方式；challenge 一次性消费，有效期 5 分钟。
4. Passkey 免密登录：`POST /auth/login/passkey/options` 不带任何用户名（discoverable），`allowCredentials` 为空；`/verify` 用断言返回的 `credentialId` 在 `auth.passkeys` 数组里定位凭据并校验。Passkey 自带用户验证，视为已满足第二因子，直接建立 `auth_level = passkey` 的会话。
5. 恢复码：8 组一次性，SHA-256 哈希存 `auth.recovery_codes`，用掉即标记 `used_at`。

**会话**

- Cookie `diting_session`：32 字节随机 token，`HttpOnly`、`SameSite=Lax`、`Path=/`，`Secure` 由 `SESSION_COOKIE_SECURE` 决定；服务端只存 SHA-256。默认有效期 7 天，每次访问更新 `last_seen_at`。
- 登出、改密、启用/停用 MFA → 撤销会话（`revoked_at`）。
- CSRF 防护不变：写方法要求 `Origin`（或 `Referer`）等于 `PUBLIC_ORIGIN`，且带自定义头 `X-DiTing-Request: 1`。

**个人中心**

- 改密码：需当前密码；成功后在同一事务里更新 `auth.password_hash`、`auth.password_updated_at`，清零 `auth.must_change_password` 与失败计数，撤销除当前会话外的全部会话。
- 启用 OTP：生成 secret（AES-GCM 加密存 `auth.otp_secret`）+ otpauth URI → 扫码 → 输入一次有效 TOTP；验证通过时**在同一事务**内置 `auth.otp_enabled = true` 与 `auth.otp_confirmed_at`，并生成 8 组恢复码（明文仅此一次展示，存 `auth.recovery_codes`）。
- 禁用 OTP：需密码 + 有效 TOTP。
- Passkey 注册/删除：注册需已登录会话；删除需密码 + 该 Passkey 的一次验证；`sign_count` 每次验证后更新，新值不大于旧值时记审计 `auth.passkey_clone_suspected`。
- 恢复码查看/重新生成：需密码 + 二次因子，明文仅展示一次。

---

## 8. REST API（改造后）

统一前缀 `/api/v1`，错误体 `{"error": {"code": "...", "message": "..."}}`。鉴权 = session cookie；写操作要求 CSRF 头。

「状态」列说明：**已实现** = 现有代码里已有（改造后保留）；**本轮** = 本次改动新增或重写；**后续** = 属于 M2/M3 里程碑，本轮不实现（接口形状先对齐设计文档）。

| 域 | 方法与路径 | 状态 | 说明 |
|---|---|---|---|
| 启动 | `POST /setup` | 本轮 | 仅未设置密码时可用，需 bootstrap token；请求体 `{password, display_name?, bootstrap_token?}` |
| 认证 | `POST /auth/login` | 本轮 | 请求体 `{password}` |
| 认证 | `POST /auth/login/otp`、`/auth/login/passkey/options`、`/auth/login/passkey/verify`、`/auth/login/recovery` | 本轮（骨架） | 二次因子；未实现时返回 `501` |
| 认证 | `POST /auth/logout`、`GET /auth/me` | 已实现 | `GET /auth/me` 返回体见 §6.3 |
| 个人中心 | `POST/PATCH /profile/password` | 已实现 | 改为读写 `system_settings` |
| 个人中心 | `GET /profile`、`POST /profile/otp/setup`、`/profile/otp/confirm`、`/profile/otp/disable`、`GET/POST /profile/passkeys`、`POST /profile/passkeys/options`、`POST /profile/passkeys/verify`、`DELETE /profile/passkeys/{id}`、`POST /profile/recovery-codes` | 本轮（骨架） | 未实现时返回 `501` |
| 系统设置 | `GET /settings` | 本轮（已实现） | 按分组返回 `system_settings` 的元数据与值（敏感项只回显 `configured` + `hint`），字段全 snake_case |
| 系统设置 | `PATCH /settings`、`POST /settings/test` | 本轮（已实现，与 M2 合并） | 按 key 更新（`null` 表示清除该项、回到环境变量口径）/ embedding 与 rerank 连通性测试 |
| MCP 令牌 | `GET /mcp-tokens`、`POST /mcp-tokens`、`POST /mcp-tokens/{id}/revoke` | 已实现（与 M1.5 合并） | 单用户模式下去掉 `created_by` 外键列，审计以 `username` 标识操作者 |
| 检索 | `POST /vulnerabilities/search` | 已实现 | 与 MCP 工具共用 service |
| 导出 | `POST /export`、`GET/POST /export/templates`、`DELETE /export/templates/{id}` | 已实现（与 M3 合并） | 模板不再记录 `created_by` 外键 |
| 运维 | `GET /etl/sources`、`POST /etl/sources/{name}/sync`、`GET /etl/backfill`、`GET /healthz` | 已实现（与 M2/M3 合并） | 触发同步的操作者从 `actorID *uuid.UUID` 改为 `actor string`（用户名） |
| 审计 | `GET /audit-logs` | 已实现（与 M3 合并） | 查询参数由 `user_id`（uuid）改为 `username`；SQL 去掉 `LEFT JOIN users`，直接读 `audit_logs.username` |

**删除**：`GET/POST /users`、`PATCH /users/{id}`、`POST /users/{id}/reset-password` 整组删除。

`GET /settings` 响应示例：

```json
{
  "items": [
    {
      "key": "embedding.base_url",
      "label": "向量服务地址",
      "description": "OpenAI 兼容的 Embedding 接口地址",
      "group": "embedding",
      "type": "string",
      "read_only": false,
      "value": "https://api.example.com/v1",
      "source": "database"
    },
    {
      "key": "embedding.api_key",
      "label": "向量服务令牌",
      "group": "embedding",
      "type": "secret",
      "read_only": false,
      "configured": true,
      "hint": "…ab12",
      "source": "database"
    }
  ]
}
```

> **合并后的口径（2026-12-06）**：设置接口与 M1.5 的设置管理页面合并，最终采用「界面词表 + 库列词表」双层设计——
> `type` 是界面词表（`string` / `secret` / `int` / `duration` / `bool` / `json`），决定控件与校验；
> `value_type` 是库列词表（`string` / `number` / `bool` / `json`），受 `system_settings.value_type` 的 CHECK 约束；
> 由 `valueTypeOf(uiType)` 固定映射（`int` → `number`、`bool` → `bool`、`json` → `json`、其余 → `string`）。
> 目录（`internal/settings/catalog.go`）是唯一来源：`auth` 组的敏感项（`auth.password_hash`、`auth.setup_token` 等）只进内部目录、不进设置页。

---

## 9. 前端改造（`web/`）

| 位置 | 变化 |
|---|---|
| `web/app/setup/page.tsx` | **新增**：初始化页（显示名 + 密码 + 初始化令牌），提交 `POST /setup` |
| `web/app/login/page.tsx` | 现为 4 个 Tab（`password` / `otp` / `passkey` / `recovery`，`:21` 起）。改为：删掉用户名输入框；页面顶部显示「DiTing」字样作为唯一身份；密码表单提交 `{password}`。若后端返回 `need_second_factor`，在同页切换到第二步（TOTP 输入 / Passkey 按钮 / 恢复码输入）。Passkey 免密登录作为独立按钮，仅当 `auth.passkeys` 非空时显示。收到 `setup_not_configured` 时显示「系统尚未初始化」与跳转 `/setup` 的链接 |
| `web/app/(app)/admin/users/page.tsx` | **删除页面** |
| `web/components/app-shell.tsx` | 删导航项 `{ href: "/admin/users", label: "用户管理", adminOnly: true }`（`:35`）；`:48` 的 `adminOnly` 过滤条件删掉（单用户下所有页面都可见）；`:102` 的角色徽章删掉，`:97` 的 `display_name \|\| username` 保留；`:90` 的用户名显示保留 |
| `web/components/protected.tsx` | `:35` 的 `adminOnly && user.role !== "admin"` 判断删掉（`adminOnly` 参数整体废弃）；`:31` 的 `must_change_password` 跳 `/profile` 逻辑保留 |
| `web/app/(app)/admin/{audit,etl,tokens,settings}/page.tsx` | 去掉 `<Protected adminOnly>` 包装（5 个 admin 页统一处理） |
| `web/app/(app)/profile/page.tsx` | `:106` 的 `user.email` 字段删除（新 `SessionUser` 无此字段）；`:111` 的角色徽章删除；`:98` 显示名改为固定 `DiTing`；保留改密表单；OTP 二维码 / Passkey 管理 / 恢复码从占位改为接后端骨架接口（未实现时维持占位提示） |
| `web/app/(app)/admin/settings/page.tsx` | 从固定字段表单改为**按 `system_settings` 元数据自动渲染**：按 `group_name` 分区，按 `value_type` 选控件（文本框 / 数字框 / 开关 / 多行 JSON），`is_secret` 的项只写不回显（留空表示不改），`is_readonly` 的项禁用 |
| `web/lib/types.ts` | `SessionUser`（`:12` 附近）改为 `{username, display_name, must_change_password, otp_enabled, passkey_count, last_login_at, created_at}`；删除 `role` 字段；删除 `UserListResponse` / `CreateUserPayload` / `UpdateUserPayload` / `ResetPasswordResponse` / `SetupPayload`（`:84`）；新增 `SettingsItem` / `SettingsListResponse` |

WebAuthn 仍直接用浏览器原生 `navigator.credentials`（`create` / `get` + base64url 编解码），不引入第三方认证 UI 库。

---

## 10. 文档同步清单

实现完成后必须同步：

- `docs/superpowers/specs/2026-12-04-diting-design.md`：§6.1 换成单用户表结构、§6.3 的 `export_templates` 去掉 `created_by`、§6.8 的 `system_settings` 段落改写为「通用 KV 表 + 元数据列」、§7 换成改造后的认证流程、§9 换成新接口表、§12 删掉 `/admin/users`、附录 A 的 PRD 同步条目更新。
- `docs/DiTing-PRD.md`：第 5 节（账号与权限）改写为单用户模式；涉及「多用户」「角色」的需求条目同步修订。
- `docs/db/2026-12-05-v0.4.0-single-user-settings.sql`：升级脚本（与迁移 0006 一致）；`docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql`：回滚脚本。
- `CHANGELOG.md`：新增 `### v0.5.0 2026-12-06` 段落，按「添加了什么功能 / 修复了什么问题 / 修改或优化了那些东西」三段式。
- `README.md`：登录说明、部署说明里涉及「初始化创建管理员账号」的描述改为单用户流程；`diting admin reset-password` 用法更新。
- `docs/web-frontend.md`：页面清单去掉 `/admin/users`、新增 `/setup`；接口对应关系更新。

---

## 11. 版本号与里程碑

- 版本：v0.3.0 → **v0.5.0**（次版本号：整模块重构，符合 AGENTS.md §5）。原定 v0.4.0，但 M2 向量能力分支也使用 v0.4.0，合并发布时把本设计顺延为 v0.5.0（见 §15）。
- 里程碑位置：本设计属于 M1.5（多因子认证完整实现）的前置改造——M1.5 的 OTP/Passkey 实现要落在新的存储模型上，先把模型改掉再实现因子。
- 推送远程时需：升级版本号、添加 `v0.5.0` tag、提交中文提交信息。

---

## 12. 风险与测试

**风险**

| 风险 | 应对 |
|---|---|
| 迁移丢失原有用户的凭据 | 单用户模式的前提就是只有一个用户；「第一个 admin」的选取规则写死在 §5.5 第 4 步（admin 优先，否则最早创建者）；回滚脚本只能还原一个用户，须在 README 写明 |
| 旧密文解不开 | **格式零变更**：新旧都用 `{"enc":true,"data":"base64(nonce‖ciphertext)>"}` 信封、同一把 `OTP_ENCRYPTION_KEY`、同样的 nonce 前置布局，现有密文原地可用 |
| `value` 列 NOT NULL 与「未设置」语义冲突 | 用 JSON null 表达未设置（`jsonb_typeof(value)='null'`），不改为可空列，避免 `Get` 返回值的空值语义二义 |
| 迁移器校验和 | 已发布的 0001–0005 一律不改，新增 0006 |
| 删列 / 删表顺序错误 | §5.5 第 7、8 步固定顺序；迁移在同一事务内，失败即整体回滚 |
| `system_settings` 的 JSON 值与关系型查询的取舍 | 单用户下凭据数量小，整体读写可接受；已在 §4.2 记录取舍 |
| 前端设置页自动渲染的类型映射不全 | `value_type` 只允许 4 种，未知类型按字符串处理并回退到文本框 |
| `audit_logs.username` 口径漂移 | §6.5 明确：用户操作写 `DiTing`，系统触发写 `'system'`，不留空 |

**测试**

- `internal/settings`：读写、默认值回落、敏感值加解密往返、类型化读取、缓存失效、**JSON null（未设置）与空字符串的区分**、播种幂等。
- `internal/auth`：会话创建/解析/撤销（去掉 userID 后）、限流计数与锁定、Passkey 凭据序列化往返、恢复码匹配与一次性。
- `internal/api`：登录（密码成功 / 密码错误 / 失败锁定 / OTP 二次因子 / must_change_password 守卫）、`/setup` 幂等（第二次返回 409）、未初始化时 `/auth/login` 返回 `setup_not_configured`、`/auth/me` 返回体形状。
- `internal/store`：`migrate_test.go:51-53` 的列断言需更新（`users` 表不再存在；`mcp_tokens` 不再有 `created_by`；`audit_logs` 改为 `username`），并新增「迁移后 `system_settings` 表结构与键位元数据符合预期」「迁移在空库上可跑通」「迁移重复执行不报错」「迁移后既有密文仍可解密」。
- 前端：`pnpm build` + `make web-check`（含 `@radix-ui/*` 依赖检查）。
- 全量：`go test ./...`、`go vet ./...`。

---

## 13. 留给实现者

**新增文件**

- `internal/settings/catalog.go`（键名常量与元数据）。
- `internal/auth/passkey.go`、`internal/auth/recovery.go`。
- `internal/store/migrations/0007_single_user_settings.sql`、`internal/store/migrations/0008_drop_users.sql`。
- `docs/db/2026-12-05-v0.4.0-single-user-settings.sql`、`docs/db/2026-12-05-v0.4.0-single-user-settings-rollback.sql`、`docs/db/2026-12-05-v0.4.0-drop-users.sql`（脚本文件名沿用 v0.4.0 前缀，与已发布的 v0.4.0 向量能力脚本并存）。
- `web/app/setup/page.tsx`。

**删除文件**

- `internal/api/handlers_users.go`、`internal/api/users.go`。
- `web/app/(app)/admin/users/page.tsx`。

**修改文件（生产代码）**

| 文件 | 改动点 |
|---|---|
| `internal/settings/settings.go` | `Set` 去 `by *uuid.UUID` 参数；新增 `GetString` / `GetBool` / `GetInt` / `GetJSON` / `Items` / `Delete`；`Get` 支持「值存在但为 JSON null」；加解密代码不动 |
| `internal/settings/settings_test.go` | 随签名变化更新，补「未设置 vs 空值」用例 |
| `internal/settings/proxy.go` | **不动** |
| `internal/api/api.go` | 删 `/users` 路由组（`:102-106`）与 `requireAdmin`（`:268-281`）；`currentUser` 精简（`:132-137`）；`requireAuth` 改读 settings（`:208-241`）；`Deps` 加 `Settings *settings.Service` |
| `internal/api/handlers_auth.go` | `handleSetup` / `handleLogin` 请求体；`recordLoginFailure` 改签名 |
| `internal/api/handlers_profile.go` | 改密改走 settings；删 `handleResetUserPassword`；`:199`、`:204` 撤销语句改无条件 |
| `internal/auth/session.go` | `Create` / `Resolve` / `RevokeAllForUser`（`:146`）/ `RevokeAllForUserExcept`（`:161`）去 `userID` |
| `internal/auth/ratelimit.go` | `AccountLock`（`:46`）/ `RecordFailure`（`:70`）/ `Reset`（`:101`）去用户名与 userID，改读写 settings |
| `internal/audit/recorder.go` | `Event.UserID`（`:62`）→ `Username`；写入语句（`:99`）改列名 |
| `internal/mcp/tokens.go` | `CreateToken` 去 `createdBy`（`:43/:64`）；`TokenSummary.CreatedBy`（`:79`）删除；`ListTokens` 查询（`:88`）去列 |
| `internal/mcp/auth.go` | `:44` 查询去 `created_by`；`TokenInfo.CreatedBy`（`jsonrpc.go:65`）删除 |
| `internal/mcp/jsonrpc.go` | `:65` `TokenInfo.CreatedBy`、`:79` `UserID` 字段删除 |
| `internal/mcp/audit_sink.go` | `:34` `UserID: ev.UserID` → `Username: ev.Username` |
| `cmd/diting/admin.go` | `runAdminResetPassword` 去用户名参数；`:170`/`:174` 撤销语句改无条件；`:303` 的 `svc.Set` 改新签名（`:236`/`:271` 读 setup token 不变） |
| `cmd/diting/cmdtoken.go` | 删 `resolveTokenOwner`（`:225`）及其调用 |
| `cmd/diting/serve.go` | `bootstrapSetupToken`（`:169`）判据改 `auth.password_hash`；`appVersion`（`:32`）→ `v0.5.0` |
| `internal/store/migrate_test.go` | `:26`、`:51-53` 的表与列断言更新 |
| `internal/api/api_test.go`、`internal/api/smoke_test.go`、`internal/api/handlers_profile_test.go`、`internal/mcp/*_test.go`、`internal/auth/*_test.go`、`cmd/diting/admin_test.go` | 随实现同步 |
| `web/lib/types.ts` | 类型调整（见 §9） |
| `web/components/app-shell.tsx`、`web/components/protected.tsx` | 删用户管理与角色相关逻辑 |
| `web/app/login/page.tsx`、`web/app/(app)/profile/page.tsx`、`web/app/(app)/admin/settings/page.tsx`、`web/app/(app)/admin/{audit,etl,tokens}/page.tsx` | 见 §9 |

> `internal/store/migrate.go` **无需修改**——迁移文件由 `//go:embed migrations/*.sql`（`migrate.go:22`）自动加载，命名规范由 `migrationNamePattern`（`migrate.go:37`，`^([0-9]{4})_([a-z0-9_]+)\.sql$`）约束，`0007_single_user_settings.sql` 符合。

**已定的判断（实现时直接照做，不需要再问）**

1. **KV 表沿用 `system_settings`，不新建表**（2026-12-05 用户确认）。Go 包 `internal/settings` 原地扩展，不新建 `internal/kv`。
2. `value` 列保持 `JSONB NOT NULL`（现状不变），「未设置」用 **JSON null** 表达；不改为可空 TEXT，也不引入 `enc:` 前缀。
3. 敏感值沿用现有信封 `{"enc":true,"data":"base64(nonce‖ciphertext)>"}`，加解密代码零改动，旧密文零搬运。
4. `auth.*` 键全部 `is_readonly = true`，界面不允许直接编辑，只能由认证接口维护。
5. `auth.password_hash` 与 `auth.recovery_codes` 存哈希（明文哈希字符串），`is_secret = false`；真正需要保密的只有 API Key、OTP 种子、初始化令牌。
6. `audit_logs.username` 口径：用户操作写 `DiTing`，系统触发写 `'system'`。
7. 迁移全程纯 SQL，无 Go 侧启动期 backfill；所有对旧表的访问用 `to_regclass('public.xxx') IS NULL` 守卫。
8. 迁移文件与升级脚本命名：`0007_single_user_settings.sql` / `2026-12-05-v0.4.0-single-user-settings.sql`。

**待确认（可以边做边定，不阻塞）**

- `GET /settings` 是否需要按分组返回（`?group=embedding`）还是一次返回全部；实现时按一次返回全部 + 前端分组渲染处理。
- Passkey 登录按钮在登录页的展示条件：先按「登录失败后提示」实现，后续如需要可加一个公开的探测接口。

---

## 14. 审查与修正记录

本文档经过两轮 builder check（子代理逐条核对代码库现状）与一次表名确认，以下问题已修正：

| # | 审查发现 | 处理 |
|---|---|---|
| 1 | 敏感数据搬迁「必须用 Go 侧 backfill」 | **驳回**。查证 `internal/settings/settings.go:274-310`，旧信封的 `data` 就是 `base64(nonce‖ciphertext)`，与新格式字节一致 → 迁移全程纯 SQL（§4.3、§5.5 第 4 步） |
| 2 | 删列清单不全，删 `users` 会失败 | 补全 5 处外键列：`sessions.user_id`、`auth_challenges.user_id`、`mcp_tokens.created_by`、`export_templates.created_by`、`system_settings.updated_by`（最后一处审查漏报，已补）→ §5.4、§5.5 第 7 步 |
| 3 | 生产代码引用被删列的清单不全 | 补全 `internal/mcp/tokens.go`、`internal/mcp/auth.go`、`internal/mcp/jsonrpc.go`、`internal/mcp/audit_sink.go`、`internal/audit/recorder.go:99`、`internal/api/handlers_profile.go:199/204`、`cmd/diting/admin.go:170/174` → §13 |
| 4 | 播种与搬迁冲突（`ON CONFLICT DO NOTHING` 会挡住真实值） | 播种只写元数据列、`value` 留 JSON null；搬迁一律 `DO UPDATE SET value = EXCLUDED.value` → §5.5 第 3、4 步 |
| 5 | 值格式转换规则缺失 | **随表名确认一并解决**：`value` 保持 JSONB，敏感值保持现有信封，**无需任何格式转换** → §4.3、§5.1 |
| 6 | `audit_logs.username` 三处口径矛盾 | 统一为 `NOT NULL DEFAULT 'DiTing'`，系统触发写 `'system'`，不留空 → §5.4、§6.5、§13 |
| 7 | 缺建索引语句 | 补 `CREATE INDEX IF NOT EXISTS idx_audit_logs_username_time ON audit_logs(username, created_at DESC)`；另补 `idx_system_settings_group` → §5.1、§5.5 第 1、6 步 |
| 8 | 漏 `RevokeAllForUserExcept` | 补入 §6.2 与 §13 |
| 9 | 限流器新签名未给 | 补 `AccountLock(ctx)` / `RecordFailure(ctx)` / `Reset(ctx)` → §6.2 |
| 10 | `requireAuth` 依赖 `sess.UserID` | 改为从 settings 读 `auth.username` / `auth.must_change_password` / `auth.otp_enabled` → §6.3 |
| 11 | 引用了不存在的接口（`/audit-logs`、`/settings`、`/mcp-tokens`、导出、ETL） | §8 增加「状态」列，明确区分「已实现 / 本轮 / 后续」 → §8 |
| 12 | `admin.go` 撤销 challenge 的 `WHERE user_id=$1` | 改为无条件作废未消费 challenge → §6.4 |
| 13 | 测试文件清单不全 | 补 `internal/store/migrate_test.go` 的断言更新点与全部受影响测试文件 → §12、§13 |
| 14 | 前端改动点不足（角色、adminOnly、email、SetupPayload、登录页 Tab 结构） | 逐条补入 §9 与 §13 |
| 15 | `auth.user_handle` 未进键位清单 | 补入 §5.2 与 §5.3（含迁移时的取值规则） |
| 16 | 没有初始化入口 | 新增前端 `/setup` 页 + 登录页未初始化提示 → §7「首次部署的入口」 |
| 17 | 「第一个 admin」未定义 | 定义为 `role='admin' AND is_active ORDER BY created_at LIMIT 1`，退化取最早用户 → §5.5 第 4 步 |
| 18 | `serve.go` 判据只改了一半 | 明确改为「`auth.password_hash` 存在且非空」；`appVersion` 同步 v0.4.0 → §6.4 |
| 19 | `internal/store/migrate.go` 无需改动 | 确认 embed 自动加载（`migrate.go:22`）与命名规范（`:37`），从「如需登记」改为「无需修改」 → §13 |
| 20 | **表名 `sys_kv` 与项目命名风格不符、且带来无谓的建表/搬迁成本** | **用户 2026-12-05 确认沿用 `system_settings`**：表原地扩列、不新建不搬数据；Go 包 `internal/settings` 原地扩展；密文信封与加解密代码零变更；`value` 保持 JSONB；迁移与升级脚本改名 `0007_single_user_settings.sql` / `2026-12-05-v0.4.0-single-user-settings.sql` → §1、§4.1、§4.3、§5.1、§5.4、§5.5、§6.1、§13 |
| 21 | **实施偏离：catalog 元数据改由代码侧单一来源负责** | 原设计让迁移 SQL 播种元数据、Go 侧再抄一份，两份目录必然漂移。改为只保留 `internal/settings/catalog.go` 一份目录，服务启动时 `settings.EnsureCatalog(ctx)` 同步进表（只更新元数据列、绝不碰 `value`）；迁移 SQL 不再播种 → §5.2、§5.5 第 3 步、§6.1 |
| 22 | **实施偏离：迁移拆成 0007（扩容搬迁）与 0008（收尾删表）两个文件** | 原设计是一个 0006 文件。拆开后「加法」与「破坏性删表」分离，出问题回滚容易；且本分支编号因另一分支占用 0006 而顺延为 0007 / 0008 → §5.5 |
| 23 | **实施偏离：`sessions.user_id` 与 `audit_logs.user_id` 两列保留不删** | 历史迁移 `0001_auth.sql:46/:108` 在这两列上建了索引，已发布的迁移不可修改（校验和校验）；删列会让「docs 脚本先执行、`diting migrate` 后重放 0001」的场景报 `column "user_id" does not exist`。本轮只摘外键约束，列保留（恒为 NULL），等重写 0001 基线时再删 → §5.4、§5.5 第 7 步 |
| 24 | **实施发现：破坏性迁移必须限定 schema** | 迁移执行时 `search_path` 可能是 `"<测试 schema>, public"`，裸表名的 `DROP TABLE IF EXISTS users` 会落到 public（真实应用库）。0008 改为先反查目标 schema（`pg_class`/`pg_namespace` + `current_schemas(false)`）再用 `EXECUTE format('... %I ...', v_schema)` 执行 → §5.5 |
| 25 | **实施发现：敏感项的值为 JSON null 时不能解密** | `auth.otp_secret` 的 `is_secret` 为真但值是 JSON null（尚未绑定 OTP），直接调 `decrypt` 会报「密文长度不合法」，导致整个设置列表接口挂掉。`settings.Get` / `All` / `Items` 三处都要跳过解密并回 `configured=false` → §6.1 |
| 26 | **实施发现：登录前未初始化要用独立的错误码** | 沿用 `setup_token_not_configured` 会与「初始化令牌不正确」混淆。新增 `setup_not_configured`：登录时系统未初始化 → 404 `setup_not_configured`；`POST /setup` 令牌不对 → 403 `setup_token_not_configured` → §8 |

已核对无误的部分：文档引用的全部 Go 符号与列名（`users.go:14/64/68`、`api.go:132/246/268`、`session.go:156`、`ratelimit.go:17-28`、`settings.go:30-53`、`recorder.go:62`、`admin.go:100/236/271/303`、`cmdtoken.go:225`、`serve.go:169`）；`users` 表列名（`0001_auth.sql:22-33`）；`system_settings` 现有 DDL（`0003_etl_settings.sql:61-67`：`key`/`value JSONB NOT NULL`/`is_secret`/`updated_by`/`updated_at`）；迁移机制（每迁移独立事务，`migrate.go:204-224`）；迁移文件名规范（`migrate.go:37`）；`POST /setup` 当前公开（`api.go:97`）；IP 限流依赖 `audit_logs.detail->>'failed'`（`ratelimit.go:126`）不受删列影响；Argon2id 与 CSRF 策略不变；`internal/settings` 的调用点（`cmd/diting/admin.go:234/236/270/271/302/303`、`cmd/diting/serve.go:75/199/202/239`、`cmd/diting/sync.go:114`）。


---

## 15. 与 M1.5 / M2 / M3 的合并（2026-12-06）

本设计（单用户模式 + 通用 KV 存储）与 `feat/m1-backend` 分支（M1.5 设置管理、M2 向量能力、M3 ETL / 审计 / 合规导出）在 2026-12-06 合并，合并带来一批语义调整，均已在本设计内同步：

| # | 合并带来的问题 | 处理 |
|---|---|---|
| 27 | **版本号撞车**：两个分支都用 v0.4.0 | M2 向量能力保留 v0.4.0（2026-12-06），本设计顺延为 **v0.5.0**（2026-12-06）；`appVersion` 与 MCP 兜底版本号同步 → §11 |
| 28 | **设置目录两份**：`internal/settings/catalog.go` 原本两份（我方 29 键 map + 集成侧 15 键 slice） | 统一为一份 slice + 一份内部 `authCatalog`；`Type`（界面词表）与 `ValueType`（库列词表）分层，`valueTypeOf()` 固定映射 → §5.2、§8 |
| 29 | **设置接口形状不一致**：我方只读 GET、集成侧 GET/PATCH/test | 采用集成侧完整实现（GET/PATCH/test），字段名以集成侧为准；`auth` 组敏感项只进内部目录、不进设置页 → §8 |
| 30 | **`settings.Set` 的 `by *uuid.UUID` 参数**：集成侧会写 `updated_by` 列，而该列已被本设计的 0008 迁移删除 | `Set` 统一为 4 参 `Set(ctx, key, value, secret)`，不再写 `updated_by` → §6.1 |
| 31 | **`requireAdmin` 依赖 `users.role`** | 单用户模式下系统只有一个身份，`requireAdmin` 保留但恒放行（区分管理类路由的语义标记）→ §6.3 |
| 32 | **审计查询依赖 `LEFT JOIN users`** | `audit.Query` 去掉 `UserID *uuid.UUID`，改 `Username string`；SQL 直接读 `audit_logs.username`，过滤参数由 `user_id` 改为 `username` → §5.4、§8 |
| 33 | **`mcp_tokens.created_by` / `export_templates.created_by` 外键列** | 两列已被 0008 迁移删除；令牌与导出模板不再记录创建者外键，审计以 `username` 标识 → §5.4 |
| 34 | **触发同步的 `actorID *uuid.UUID`** | 改为 `actor string`（用户名）；`audit.Event` 的 `UserID` 字段在合并前已改为 `Username` → §6.3 |
| 35 | **迁移编号双方都用 0007 / 0008** | 迁移 version 取「文件名去掉 `.sql`」全串（`internal/store/migrate.go:41`），同号不同名互不冲突；排序为 `0007_embedding_vectors` < `0007_single_user_settings` < `0008_drop_users` < `0008_embedding_retry_backoff`，互不依赖 → §5.5 |
| 36 | **集成侧测试大量依赖 `users` 表** | 全部改为单用户口径：不建用户行、会话不带用户、`NewLimiter` 传 settings 服务、`SyncTrigger` 用字符串操作者 → §12 |
