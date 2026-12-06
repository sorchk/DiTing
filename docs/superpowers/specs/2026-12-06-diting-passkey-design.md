# 谛听 Passkey 设计文档

- 日期：2026-12-06
- 状态：已定稿（用户已裁定依赖方案与本轮范围）
- 关联：[单用户 KV + MFA 设计文档](./2026-12-05-diting-single-user-kv-design.md) §5.3 / §5.4 / §7 / §8
- 关联：[谛听 PRD](../../DiTing-PRD.md) 验收表 M1.5-02 ~ M1.5-04

## 1. 背景与目标

PRD 验收表里有四项 Passkey 条目尚未落地：注册（多设备、命名）、作为第二因子登录、独立登录（discoverable credentials）、删除（需密码 + 该 Passkey 验证）。

现有代码里 `internal/api/api.go` 只挂了两个占位路由：

```go
v1.POST("/auth/login/passkey/options", s.handleNotImplemented("Passkey 登录"))
v1.POST("/auth/login/passkey/verify", s.handleNotImplemented("Passkey 登录"))
```

存储层已有雏形（`internal/auth/passkey.go` 的 `PasskeyCredential` / `LoadPasskeys` / `SavePasskeys` / `CheckPasskeySignCount`），设置键 `auth.passkeys` / `auth.user_handle` 也已就位。

本轮目标：**后端 + 前端全链路**实现 Passkey 注册、列表、删除、免密登录、作为第二因子登录，并补齐审计与克隆检测。

### 非目标

- 不做 Passkey 同步（多设备凭据同步由认证器厂商负责，本系统只存本机注册的凭据）。
- 不引入第三方前端认证 UI 库，用浏览器原生 `navigator.credentials`。
- 不做「用 Passkey 找回密码」等替代恢复码的流程。

## 2. 关键决策

| 决策点 | 结论 | 理由 |
| --- | --- | --- |
| 协议栈 | 引入 `github.com/go-webauthn/webauthn v0.18.2` | WebAuthn 规范的完整实现（含 COSE、attestation 校验、UV 校验），避免自研密码学；模块缓存中已就位，可离线构建 |
| 凭据存储 | 复用 `system_settings` 的 `auth.passkeys`（JSON 数组） | 沿用单用户 KV 设计，不新增表、不改表结构 → 无需 DDL 与迁移脚本 |
| 挑战态存储 | 复用 `auth_challenges` 的 `state`（JSONB）+ `challenge` 列 | 该表已预留 `kind` 取值 `passkey_register` / `passkey_delete` / `passkey_reauth` 与 `state JSONB`，正好承载 WebAuthn SessionData |
| 免密登录 | `allowCredentials` 留空，断言回来后用 `credential_id` 定位凭据 | discoverable credential 的标准做法；服务端凭据表可枚举，但不必在挑战里下发全量 ID |
| 二次因子 | Passkey 自带用户验证（UV），视为已满足第二因子 | 与 PRD「Passkey 登录（作为第二因子）」一致；会话 `auth_level` 记 `password+passkey` |
| 删除凭据 | 需「当前密码 + 该 Passkey 的一次断言」 | 断言需要服务端先发 challenge，故新增 `POST /profile/passkeys/reauth` 端点 |
| 依赖洁净度 | 前端不引第三方库 | 设计文档 §12 约束 |

## 3. 依赖与配置

```
require github.com/go-webauthn/webauthn v0.18.2
```

间接依赖：`github.com/fxamacker/cbor/v2 v2.9.4`、`github.com/go-webauthn/x v0.3.1`、`github.com/go-viper/mapstructure/v2 v2.5.0`、`github.com/google/go-tpm v0.9.8`、`github.com/tinylib/msgp v1.6.4`、`github.com/x448/float16 v0.8.4`、`golang.org/x/crypto`。

配置项（已在 `internal/config/config.go` 中存在）：

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `WEBAUTHN_RP_ID` | `localhost` | 依赖方 ID，**必须与浏览器地址栏域名一致** |
| `WEBAUTHN_RP_ORIGIN` | 跟随 `PUBLIC_ORIGIN` | 允许的来源 |
| `WEBAUTHN_RP_NAME` | `谛听` | 依赖方显示名 |

> C7 约束：用 IP 直连（如 `http://127.0.0.1:9191`）时浏览器不允许创建/使用 Passkey，必须走域名访问。

## 4. 数据模型

### 4.1 `auth.passkeys`（JSON 数组）

在设计文档 §5.3 的结构上**追加三个标志位**（WebAuthn 校验时需要）：

```json
[
  {
    "id": "uuid",
    "credential_id": "base64url",
    "user_handle": "base64url",
    "public_key": "base64url",
    "algorithm": -7,
    "aaguid": "uuid",
    "sign_count": 12,
    "transports": ["internal", "hybrid"],
    "name": "MacBook Pro",
    "created_at": "RFC3339",
    "last_used_at": null,
    "backup_eligible": true,
    "backup_state": true,
    "user_verified": true
  }
]
```

追加理由：`go-webauthn` 在登录校验时会比对响应里的 `BE`（backup eligible）标志与存储值，不一致直接判定校验失败；`BS`（backup state）同理需要追踪。

### 4.2 `auth_challenges.state`（JSONB）

```json
{
  "mode": "register | factor | discoverable | reauth",
  "session": { "...webauthn.SessionData..." },
  "login_challenge_id": "uuid",
  "passkey_id": "uuid",
  "name": "备用手机"
}
```

`login_challenge_id` 只在 `factor` 模式出现：指向第一步密码登录签发的挑战，Passkey 校验通过后要一并消费掉，否则同一个挑战还能再走一次验证码登录。

`mode` 决定 `/auth/login/passkey/verify` 与 `/profile/passkeys/verify` 的语义：

| mode | 来源 | 校验方式 | 成功后果 |
| --- | --- | --- | --- |
| `discoverable` | `POST /auth/login/passkey/options`（无 challenge_id） | `ValidateDiscoverableLogin`，用 `credential_id` 反查凭据 | 建立会话 `auth_level=passkey` |
| `factor` | `POST /auth/login/passkey/options`（带第一因子 challenge_id） | `ValidateLogin`，凭据必须属于已注册列表 | 建立会话 `auth_level=password+passkey` |
| `register` | `POST /profile/passkeys/options` | `CreateCredential` | 新增一条凭据 |
| `reauth` | `POST /profile/passkeys/reauth` | `ValidateLogin`（限定单个凭据） | 允许删除该凭据 |

## 5. 接口

统一前缀 `/api/v1`，错误体 `{"error":{"code":"...","message":"..."}}`，写操作需 CSRF 头。

| 方法与路径 | 鉴权 | 请求体 | 响应 | 说明 |
| --- | --- | --- | --- | --- |
| `GET /auth/passkey/status` | 公开 | — | `{available, rp_id, reason}` | 服务端是否启用 Passkey（登录页据此显示入口） |
| `POST /auth/login/passkey/options` | 公开 | `{challenge_id?}` | `{challenge_id, public_key}` | 无 `challenge_id` → 免密登录（discoverable）；有 → 第二因子 |
| `POST /auth/login/passkey/verify` | 公开 | `{challenge_id, credential}` | `{ok, username, auth_level}` | 校验断言并建立会话 |
| `GET /profile/passkeys` | 会话 | — | `{passkeys:[...]}` | 凭据列表 |
| `POST /profile/passkeys/options` | 会话 | `{name?}` | `{challenge_id, public_key}` | 注册第一步 |
| `POST /profile/passkeys/verify` | 会话 | `{challenge_id, credential}` | `{ok, passkey:{...}}` | 注册第二步（名字在第一步就随挑战存下） |
| `POST /profile/passkeys/reauth` | 会话 | `{passkey_id}` | `{challenge_id, public_key}` | 删除前的再认证第一步 |
| `DELETE /profile/passkeys/:id` | 会话 | `{password, challenge_id, credential}` | `{ok}` | 删除（密码 + 断言） |

`credential` 是浏览器 `PublicKeyCredential.toJSON()` 的产物，服务端用 `protocol.ParseCredentialCreationResponseBytes` / `protocol.ParseCredentialRequestResponseBytes` 解析。

## 6. 登录流程

1. **免密登录**：`POST /auth/login/passkey/options`（无 challenge_id）→ 前端 `navigator.credentials.get()` → `POST /auth/login/passkey/verify` → 建立会话 `auth_level=passkey`。
2. **作为第二因子**：密码校验通过后，若系统已注册过 Passkey，`available_factors` 追加 `"passkey"`，服务端建立 `kind=login_passkey` 的 challenge（`mode` 暂为 `factor`）。前端选 Passkey → `POST /auth/login/passkey/options`（带该 `challenge_id`）→ 生成并保存 WebAuthn SessionData → 前端断言 → `POST /auth/login/passkey/verify` → 建立会话 `auth_level=password+passkey`。

会话与限流沿用既有实现：登录成功清零失败计数、刷新 `auth.last_login_at`、写审计 `auth.login`（detail 记 `method`）。

## 7. 安全规则

- **挑战一次性**：所有 Passkey 挑战 5 分钟有效、一次性消费（沿用 `auth_challenges.consumed_at`）。
- **克隆检测**：每次验证成功后比较 `sign_count`，新值不大于旧值（且不都是 0）视为疑似克隆：写审计 `auth.passkey_clone_suspected`，**拒绝登录**并要求重新注册。
- **用户验证**：注册与登录挑战都要求 `userVerification: "preferred"`。免密登录时 Passkey 是唯一凭据，断言的 UV 标志必须为 true，否则拒绝（否则一个被他人拿走的认证器就能直接登录）；作为第二因子时密码已经校验过，Passkey 只作补充，允许仅用户在场（UP）。
- **删除**：必须同时提供当前密码与该凭据的一次有效断言。
- **审计**：注册 `auth.passkey_register`、删除 `auth.passkey_delete`、克隆疑似 `auth.passkey_clone_suspected`、登录 `auth.login`。
- **RP ID 校验**：挑战的 `rpId` 由服务端配置决定，客户端无法覆盖。

## 8. 前端

- **登录页**：新增「使用 Passkey 登录」按钮（免密）；第二因子面板在 `available_factors` 含 `passkey` 时展示「使用 Passkey 验证」。
- **个人中心**：新增第四个页签「Passkey」，列出凭据（名称、创建时间、最近使用、备份状态），支持「注册新 Passkey」（可命名）与「删除」（密码 + 设备验证）。
- 使用浏览器原生 API，零第三方依赖：

```ts
const cred = await navigator.credentials.create({ publicKey });
const raw = cred.toJSON();               // 直接发给服务端
```

## 9. 验收

对应 PRD 验收表：

- M1.5-02 Passkey 注册（多设备，命名）：可注册多条凭据、分别命名、列表可见。
- M1.5-03 Passkey 登录（作为第二因子）：密码 + Passkey 断言后建立会话，`auth_level=password+passkey`。
- M1.5-04 Passkey 独立登录：discoverable credential 直接登录，`auth_level=passkey`。
- 删除：需密码 + 该 Passkey 验证，删除后审计留痕。

## 10. 未决与后续

- 凭据目前存 `system_settings` 的 JSON 数组里，凭据数量多时读写放大；单用户场景下可接受，后续如需可迁到独立表（届时需 DDL + 迁移脚本）。
- 恢复码与 Passkey 并存时的因子选择交互只做了「按 factors 列表逐个尝试」，未做统一选择器。
