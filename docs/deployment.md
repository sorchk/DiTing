# 谛听 DiTing 部署文档

> 面向内网运维的独立上线手册。读完这一篇，你应当能在一个只有「一个 Go 二进制 + 一个已有的远程 PostgreSQL」的机器上把谛听跑起来，并让 MCP 客户端接上。
>
> 文档口径：本文描述的是 **v0.4.0** 的实际行为。凡是「还没做」的地方，都直接写明现状与计划，不做模糊表述。

---

## 1. 适用范围与部署形态

### 1.1 交付形态

| 项 | 说明 |
| --- | --- |
| 进程 | **单进程、单端口**。Go 二进制内嵌 Next.js 静态导出，同时提供 `/api/v1`（REST）、`/mcp`（MCP）、`/`（前端）与 `/healthz`。 |
| 监听 | 默认 `127.0.0.1:9191`，由 `BIND_ADDR` 决定。对外访问通过反向代理暴露。 |
| 数据库 | **已有的 PostgreSQL 实例**（本项目实例：`127.0.0.1:5436/diting`，实际地址以部署环境的 `.env` 为准）。仓库不提供 docker compose / 容器编排。 |
| 依赖 | 运行时零外部依赖；可选依赖只有 Embedding / Rerank 模型服务（不配置时系统功能完整，检索退化为纯工程模式）。 |

进程内部同时跑四件事：HTTP 服务、ETL 定时调度、迁移执行（仅启动时）、向量回填消费者（服务启动后自动接手队列里已有的待办，见 [§11.2](#112-回填)）。

### 1.2 目录

```
/opt/diting/
├── diting            # 编译好的二进制（linux/arm64 或 linux/amd64）
├── .env              # 环境变量文件（权限 600，不要进版本库）
└── backups/          # 备份与 pg_dump 输出
```

二进制有两个来源：自己按 [§2.3 编译](#23-编译) 构建，或从 GitHub Releases 下载对应标签的预编译包
（`diting_<版本>_<平台>_<架构>.tar.gz` / `.zip`，同目录附 `SHA256SUMS.txt` 校验和，校验后再解压使用）。
压缩包内含二进制、LICENSE 与 README，解压出来的 `diting` 直接放到 `/opt/diting/diting` 即可——
运行时不需要 Node.js，也不需要单独部署前端。

### 1.3 资源基线

规模基线（设计文档 D12）：**4C8G、十几人并发**。

- 内存：Go 进程常驻 100–300 MB（不含 pgvector 的内存占用——pgvector 的 HNSW 检索在 PostgreSQL 侧）。
- CPU：空闲时接近 0；ETL 同步与向量回填期间明显升高（回填实测 4 并发约 48–93 条/秒，CPU 约 1–2 核）。
- 磁盘：见 [§13 磁盘预算](#13-磁盘预算与容量估算)。

---

## 2. 前置条件

### 2.1 数据库

| 项 | 要求 | 说明 |
| --- | --- | --- |
| 版本 | PostgreSQL 16+ | 设计文档 §5 标注基线为 18.3；16 起支持 `pg_trgm` / `pgvector` 的所需特性。 |
| 扩展 `pg_trgm` | 必须，trusted 扩展 | 账号可自行安装，统一装在 `public`。 |
| 扩展 `vector` | 用了语义检索就必须装 | **需超级用户安装**（pgvector 0.8.x）。不装也能跑——只是迁移 0007 会失败。 |
| 权限 | 建表、建索引、建 schema | 迁移在事务里建表建索引；集成测试会在应用库内建独立 schema（`diting_test_<pid>_<nano>`）并在结束时 `DROP SCHEMA ... CASCADE`。 |
| 连接 | 应用账号与测试账号可共用 | 远程账号没有 CREATEDB 权限也不影响——测试用 schema 隔离。 |

安装扩展（超级用户执行一次）：

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS vector  WITH SCHEMA public;
```

> **测试注意事项**：测试连接的 `search_path` 是 `<测试schema>, public`。`public` 必须留在 `search_path` 里才能解析扩展对象，因此测试代码**禁止硬编码 `public.` 前缀**，一律用不带前缀的表名，让它落在测试 schema 中。这是应用侧代码与运维脚本都要遵守的约定。

### 2.2 网络

| 方向 | 需要 | 说明 |
| --- | --- | --- |
| 入站 | 反代 → Go 进程 | 单端口即可。 |
| 出站 | 三个漏洞源 | cvelistV5（GitHub 归档）、NVD API、OSV（`osv-vulnerabilities` 仓库）。可配 HTTP/SOCKS5 代理。 |
| 出站 | 模型服务（可选） | Embedding / Rerank，OpenAI 兼容 REST。 |
| 出站 | CNNVD | **不需要**。CNNVD 走手工导入通道（§11.3）。 |

### 2.3 编译

```bash
git clone <仓库> /tmp/diting-src && cd /tmp/diting-src
# 前端静态产物要一并打进二进制（embed.FS）
cd web && corepack enable && pnpm install --frozen-lockfile && pnpm run build && cd ..
make build            # 产物在 ./diting
```

Makefile 目标：`build`（前端 + 后端）、`test`、`lint`、`migrate`、`web-build`、`web-dev`、`web-check`。

---

## 3. 环境变量清单

配置全部来自环境变量（`.env` 不提交仓库）。完整样例见仓库里的 `.env.example`。

### 3.1 服务

| 变量 | 默认 | 必填 | 说明 |
| --- | --- | --- | --- |
| `BIND_ADDR` | `127.0.0.1:9191` | 否 | 监听地址。反代在本机时保持默认。 |
| `PUBLIC_ORIGIN` | `http://localhost:9191` | **是** | 用户访问的固定来源，必须是 http(s) 绝对 URL。CSRF 校验、Origin 校验、WebAuthn origin 都以它为准。 |
| `SESSION_COOKIE_SECURE` | `false` | 否 | 置于 TLS 反代之后时设为 `true`（Cookie 只走 HTTPS）。 |
| `SESSION_TTL` | `168h` | 否 | 会话有效期。 |
| `LOG_LEVEL` | `info` | 否 | `debug` / `info` / `warn` / `error`。 |

### 3.2 WebAuthn（Passkey）

| 变量 | 默认 | 必填 | 说明 |
| --- | --- | --- | --- |
| `WEBAUTHN_RP_ID` | `localhost` | 用 Passkey 时必填 | 必须是浏览器地址栏里的域名，**不能是 IP**。配成 IP 时服务照常启动，但 Passkey 功能会自动关闭（登录页不显示入口，`GET /api/v1/auth/passkey/status` 会说明原因）。 |
| `WEBAUTHN_RP_ORIGIN` | 等于 `PUBLIC_ORIGIN` | 否 | **必须与 `PUBLIC_ORIGIN` 一致**，否则启动即报配置错误。 |
| `WEBAUTHN_RP_NAME` | `谛听` | 否 | 显示名。 |

### 3.3 数据库与认证

| 变量 | 默认 | 必填 | 说明 |
| --- | --- | --- | --- |
| `DATABASE_URL` | — | **是** | `postgres://user:pass@host:port/db`。 |
| `OTP_ENCRYPTION_KEY` | — | **是** | 32 字节（AES-GCM），支持 64 位 hex 或 32 字节明文。**用于加密系统设置里的敏感项**（Embedding/Rerank API Key）。换密钥会导致已存的密文无法解密。 |
| `SETUP_TOKEN` | 空 | 否 | 初始化令牌。留空时首次启动随机生成并打印到启动日志，之后可用 `diting setup-token` 重新打印。 |

### 3.4 MCP

| 变量 | 默认 | 必填 | 说明 |
| --- | --- | --- | --- |
| `MCP_ALLOWED_ORIGINS` | 等于 `PUBLIC_ORIGIN` | 否 | 允许访问 `/mcp` 的 Origin，逗号分隔。浏览器侧的 MCP 客户端需要。纯命令行客户端不发送 Origin，不受影响。 |

### 3.5 AI 增强（全部可选）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `EMBEDDING_BASE_URL` | 空 | OpenAI 兼容地址。留空即纯工程模式。 |
| `EMBEDDING_API_KEY` | 空 | 多数自建服务也要 Bearer 头。 |
| `EMBEDDING_MODEL` | 空 | 模型名（如 `bge-m3`）。 |
| `EMBEDDING_DIM` | `1024` | **建列时写死**。改了必须走 `diting embedding rebuild`（§12.3）。 |
| `EMBEDDING_TIMEOUT` | `2s` | 单次请求超时。 |
| `RERANK_BASE_URL` / `RERANK_API_KEY` / `RERANK_MODEL` / `RERANK_TIMEOUT` | 空 / `3s` | Rerank 服务（可选）。未配置即纯工程模式；配置后需在检索页显式开启「结果重排」。检索侧另有 3 秒硬超时，超时保留原排序并标记 `rerank_timeout`。 |
| `AI_PROXY` | 空 | 模型 API 专用代理：`http(s)://` 或 `socks5(h)://`。留空直连。 |

> **安全提示（R12）**：设置页允许把 Embedding/Rerank 指向外网并配代理，意味着查询文本会离开内网。内网敏感场景请把模型服务指向本地并留空代理。

### 3.6 ETL

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `ETL_SOURCES` | `cvelistv5,nvd,osv` | 自动同步的来源。写成 `cnnvd` 无效（CNNVD 走手工导入）。 |
| `ETL_OSV_ECOSYSTEMS` | `npm,pypi,go,maven,debian,alpine` | OSV 生态范围。 |
| `ETL_SYNC_INTERVAL` | `24h` | 同步间隔。 |
| `ETL_NVD_API_KEY` | 空 | NVD API Key（强烈建议配置，配了才有更高速率）。 |
| `ETL_HTTP_TIMEOUT` | `60s` | 抓取的**空闲读超时**：连续这么久没收到任何响应数据才判定为卡死。慢速但持续有数据的下载不会被打断（大包体场景必需）；整体兜底上限为 60 分钟。 |
| `ETL_USER_AGENT` | `diting/1.0 (+local)` | 抓取 UA，**请改成你自己的联系方式**。 |
| `ETL_PROXY` | 空 | 抓取代理。 |
| `ETL_IMPORT_ENABLED` | `true` | 手工导入开关（`diting import cnnvd`）。显式设为 `0`/`false`/`off`/`no` 时拒绝执行；与定时抓取相互独立。 |
| `ETL_AVD_ENABLED` | `false` | 是否启用 AVD（阿里云漏洞库）来源。**默认关闭**：它是可选补充源，且站点结构不稳定，失败静默跳过。也可以在管理端「系统设置 → ETL」里开关。 |
| `ETL_AVD_CRAWL_INTERVAL` | `24h` | AVD 的抓取周期（与其它来源的同步间隔相互独立）。手动触发同步不受这个周期限制。 |

---

## 4. 首次部署

### 步骤 1：放二进制与配置

```bash
sudo install -d -m 750 /opt/diting && sudo install -m 755 diting /opt/diting/diting
sudo install -m 600 .env /opt/diting/.env
```

`.env` 至少要有：`DATABASE_URL`、`OTP_ENCRYPTION_KEY`、`PUBLIC_ORIGIN`、`WEBAUTHN_RP_ID`、`WEBAUTHN_RP_ORIGIN`。

### 步骤 2：装扩展（若未装）

见 §2.1。**装了 pgvector 才能用语义检索**。

### 步骤 3：迁移数据库

```bash
cd /opt/diting && set -a && . ./.env && set +a
./diting migrate --allow-remote
```

- `--allow-remote` 必须显式加，否则拒绝写非本机数据库（防手滑）。
- 迁移是顺序 SQL 文件，幂等，记录在 `schema_migrations`；已发布的迁移文件**不可修改**，改结构必须新增文件。
- 每次结构变更都在 `docs/db/` 留一份等价升级脚本（`年-月-日-v版本号-功能名.sql`，首行 `SET search_path = public;`）。

### 步骤 4：拿初始化令牌

```bash
./diting setup-token --allow-remote          # 打印
./diting setup-token --generate --allow-remote  # 库里没有时生成一个
```

令牌来源优先级：环境变量 `SETUP_TOKEN` > 系统设置里保存的令牌（`serve` 首启自动生成）。

### 步骤 5：初始化系统唯一账号

单用户模式下系统只有一个身份、显示名默认 **DiTing**，初始化只需设定密码（可同时指定显示名）：

```bash
curl -sS -X POST http://127.0.0.1:9191/api/v1/setup \
  -H 'Content-Type: application/json' \
  -H 'X-DiTing-Request: 1' \
  -H "Origin: $PUBLIC_ORIGIN" \
  -H "X-Setup-Token: $TOKEN" \
  -d '{"password":"<强密码>","display_name":"DiTing"}'
```

- 令牌也可以放请求体的 `bootstrap_token` 字段。
- `POST` 也在 CSRF 守卫范围内：**必须带 `X-DiTing-Request: 1` 头，且 `Origin`（或 `Referer`）等于 `PUBLIC_ORIGIN`**，否则返回 403。
- 密码规则由服务端校验（至少 8 位），用 Argon2id 存储；显示名留空则用 **DiTing**。
- 初始化令牌错误 → `403 invalid_setup_token`；系统已初始化 → `409 setup_done`。
- 也可以在浏览器打开 `/setup` 页面完成同一件事。

### 步骤 6：启动服务

```bash
cd /opt/diting && set -a && . ./.env && set +a
./diting serve --allow-remote
```

systemd 单元示例：

```ini
[Unit]
Description=Diting vulnerability intelligence service
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/opt/diting
EnvironmentFile=/opt/diting/.env
ExecStart=/opt/diting/diting serve --allow-remote
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/diting

[Install]
WantedBy=multi-user.target
```

### 步骤 7：反向代理

见 [§6 反向代理与固定域名](#6-反向代理与固定域名)。

### 步骤 8：验收

```bash
curl -sS http://127.0.0.1:9191/healthz
# {"status":"ok","database":"ok","checked_at":"..."}
```

`/healthz` **不鉴权**，供 LB / 容器探针使用；数据库不可用时返回 503。

浏览器打开固定域名 → 用步骤 5 的账号登录 → 检索页输入产品名，能出结果即部署成功。

---

## 5. 固定域名、WebAuthn 与同源约束

### 5.1 为什么必须固定域名

谛听是**单端口单进程**设计：前端静态资源、`/api/v1`、`/mcp` 同源。这让 CORS、CSRF、WebAuthn origin 三件事同时变简单，代价是**对外只能暴露一个固定域名**（设计决策 D13）。

三条硬约束：

1. `PUBLIC_ORIGIN` 必须是用户实际访问的地址（协议 + 域名 + 端口）。
2. `WEBAUTHN_RP_ORIGIN` 必须与 `PUBLIC_ORIGIN` 完全一致——否则**启动即失败**（配置校验会直接报错）。
3. `WEBAUTHN_RP_ID` 必须是该域名，**不能是 IP**。

### 5.2 用 IP 访问会怎样

用 `http://<内网 IP>:9191` 访问时，前端与 REST 都能用，但：

- **Passkey 不可用**（RP ID 不能是 IP）——M1.5-02 的 Passkey 功能尚未上线，目前只影响 Passkey 路线。
- 浏览器的 Cookie 策略、`SameSite` 行为在跨子域场景下更容易出问题。

运维建议：内网 DNS 里给一台机器起名，例如 `diting.internal`，反代监听 443。

### 5.3 CSRF

所有写操作（POST/PATCH/DELETE）必须同时满足：

- 请求头带 `X-DiTing-Request: 1`；
- `Origin` 或 `Referer` 指向 `PUBLIC_ORIGIN`。

不满足返回 `403 csrf_failed`。这是给浏览器端调用用的；服务端到服务端调用 MCP 不走这条路径（Bearer 认证）。

---

## 6. 反向代理与固定域名

### 6.1 Nginx 示例

```nginx
server {
    listen 443 ssl;
    server_name diting.internal;

    ssl_certificate     /etc/nginx/certs/diting.crt;
    ssl_certificate_key /etc/nginx/certs/diting.key;

    # 前端与 API 都要透传原始 Host（WebAuthn 与 Origin 校验依赖它）
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    location / {
        proxy_pass http://127.0.0.1:9191;
        proxy_http_version 1.1;

        # MCP Streamable HTTP 可能使用 SSE 长连接：必须关缓冲
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
```

> **服务端不信任任何代理头**：客户端 IP 只取连接来源地址（`SetTrustedProxies(nil)`），避免伪造 `X-Forwarded-For` 绕过 IP 限流。因此反代**不要**指望服务端的审计日志里记到真实客户端 IP——审计里的 IP 是反代地址。需要真实 IP 时要改代码（放开 trusted proxies 并加入白名单），不要直接改反代头。

### 6.2 用 TLS 时

- `SESSION_COOKIE_SECURE=true`（Cookie 只走 HTTPS）。
- `PUBLIC_ORIGIN` 用 `https://` 开头。
- `WEBAUTHN_RP_ORIGIN` 同样用 `https://`。

### 6.3 端口

Go 进程只监听一个端口（默认 9191）。反代对外的端口（80/443）与它无关，但 `PUBLIC_ORIGIN` **必须写对外的那个**，包括非默认端口（如 `https://diting.internal:8443`）。

---

## 7. 初始化令牌与破窗手段

内网系统不能把自己锁死，所以保留了两条本机通道。**它们都需要能登上服务器、且能访问数据库。**

| 手段 | 命令 | 作用 |
| --- | --- | --- |
| 打印初始化令牌 | `diting setup-token [--generate] [--allow-remote]` | 重新拿到初始化令牌（用于重新初始化或重新设定密码）。 |
| 重置密码 | `diting admin reset-password [--allow-remote]` | 本机破窗：重置系统唯一用户的密码，**并撤销其全部会话与未消费的 challenge**。新密码只显示一次。 |

审计要点：这两条命令都会在库里留下痕迹——`reset-password` 写 `user.reset_password` 审计事件（单用户模式下审计里的用户名固定为 DiTing）；`setup-token --generate` 写设置变更事件。

---

## 8. MCP 接入：静态 Bearer Token 与 OAuth 的关系

### 8.1 创建令牌

界面（推荐）：`/admin/mcp` → 下半部分「MCP 令牌」→ 创建 → **明文只显示这一次**，库里只存 SHA-256 摘要与可公开前缀。

命令行（破窗/自动化）：

```bash
./diting mcp-token create --name claude-desktop --user admin --allow-remote
./diting mcp-token list --allow-remote
```

吊销：界面 `/admin/mcp` → 吊销（写审计 `mcp.token_revoke`），或 `POST /api/v1/mcp-tokens/{id}/revoke`。

接入前想确认工具行为：界面 `/admin/mcp` 上半部分「MCP 工具」列出本服务提供的全部工具，填参数后点「运行测试」即可试调（会写审计 `mcp.tool_call`），无需手工拼 JSON-RPC 请求。

### 8.2 客户端怎么配

```
POST https://diting.internal/mcp
Authorization: Bearer dtk_xxxxxxxxxxxxxxxx
Content-Type: application/json
Accept: application/json, text/event-stream
```

### 8.3 关于 OAuth 2.1 的说明（务必知悉）

MCP 授权规范对 HTTP 传输是 **SHOULD** 遵循 OAuth 2.1 + RFC9728 元数据发现。谛听按设计决策 D6 采用**静态 Bearer Token**，属于规范允许的「自定义认证策略」，但代价是：

- **客户端不能自动发现授权服务器**。支持自动发现的客户端在收到 401 后会尝试发现授权服务器并失败。
- 因此客户端必须**手工配置** `Authorization: Bearer <token>`，不做自动授权流程。
- 谛听的 401 响应**故意不带** `resource_metadata` 参数——带了会让客户端去发现一个不存在的授权服务器。
- 401 响应带 `WWW-Authenticate: Bearer realm="diting", error="invalid_token"`。

若将来需要标准 OAuth 路径，可以在**不改令牌模型**的前提下增量实现 RFC9728 元数据端点；v1.0 不做。

### 8.4 兼容性说明

官方 MCP Inspector 停留在 2025-11-25 规范，用 `initialize` 握手。谛听的 `/mcp` 提供了旧版兼容层，Inspector 可直接 `initialize` → `tools/list` → `tools/call` 通过；2026-07-28 规范路径（`server/discover`、头校验、令牌认证）由报文级测试覆盖。

### 8.5 Origin 校验

`/mcp` 会校验 `Origin` 是否在 `MCP_ALLOWED_ORIGINS` 里（默认等于 `PUBLIC_ORIGIN`）。浏览器端 MCP 客户端需要把该 Origin 列入允许列表；纯命令行客户端不发送 Origin，不受影响。

### 8.6 工具调用审计

每次 `tools/call` 写一条审计事件，含：令牌 ID、动作名、**耗时毫秒**、结果条数、降级状态与原因。可在 `/admin/audit` 按动作查。

---

## 9. 二次因子与恢复流程（当前状态）

| 能力 | 状态 |
| --- | --- |
| 密码登录（Argon2id）、会话、限流 | ✅ 已上线 |
| 自助改密 | ✅ 已上线（`POST /api/v1/profile/password`） |
| 重置系统唯一用户的密码（临时密码一次显示 + 强制改密） | ✅ 已上线 |
| TOTP 二步验证 + 恢复码 | ✅ 已上线（v0.6.0） |
| 二次因子登录流程（challenge 表） | ✅ 已上线（v0.6.0） |
| 个人中心 API 与界面 | ✅ 已上线（v0.6.0） |
| Passkey 注册 / 验证 / 免密登录 | ⏳ **未实现** |

单用户模式下没有 `users` / `user_passkeys` / `user_recovery_codes` 三张表（迁移 `0008_drop_users` 已删除）：认证状态统一存 `system_settings` 的 `auth.*` 键——`auth.otp_enabled`（是否启用动态口令）、`auth.otp_secret`（加密存放的 TOTP 密钥）、`auth.otp_confirmed_at`（确认时间）、`auth.recovery_codes`（恢复码摘要 JSON 数组）、`auth.passkeys`（Passkey 凭证 JSON 数组，预留）。登录用的 challenge 仍存在 `auth_challenges` 表里，但该表已无 `user_id` 列。

因此当前的口径是：

- **密码是主因子**；账号可以在个人中心自助启用 TOTP 动态口令，也可以不启用。
- 启用 TOTP 后：登录需要「密码 + 动态口令或恢复码」；改密码、重新生成恢复码同样要过一次第二因子。
- 恢复码一次性使用，只在启用/重新生成时展示一次；全部用尽后只能用 `diting admin reset-password` 破窗。
- 破窗手段仍然是 §7 的 `diting admin reset-password`——启用二次因子不会关掉它。
- Passkey 尚未上线，不要向用户承诺「可以用 Passkey 登录」。

---

## 10. 数据同步（ETL）

### 10.1 自动同步

`serve` 启动后按 `ETL_SYNC_INTERVAL` 定时同步 `ETL_SOURCES` 里的来源，用 PostgreSQL advisory lock 保证同一来源不会被两个实例同时跑（单进程部署也保留这道锁，防止手动触发与定时任务撞车）。

手动触发一轮：

```bash
./diting sync --allow-remote                       # 全部来源
./diting sync --source nvd --allow-remote          # 单个来源
```

界面触发：`/admin/etl` → 数据源行上的「立即同步」。接口是 `POST /api/v1/etl/sources/{name}/sync`，**异步**执行、立即返回 202；已在跑返回 409；未启用返回 400。

### 10.2 同步状态从哪看

- 界面：`/admin/etl`（数据源状态、最近同步时间、累计条数、最近一次抓取/入库/失败计数、失败原因横幅）。
- 接口：`GET /api/v1/etl/sources`（仅 admin）。
- 库里：`sync_state`（游标与最近状态）、`sync_runs`（每一轮的开始/结束/条数）。

### 10.3 CNNVD：手工导入通道

**CNNVD 不做自动抓取**。调研结论（M1-06）：站点接口需要前端签名，抓取等同于逆向，因此降级为管理员手工导入官方 XML 包。

```bash
./diting import cnnvd <文件或目录>
```

- 支持目录批量导入；导入是幂等的（同一编号重复导入不会产生重复记录）。
- 详细说明见 `docs/etl/cnnvd.md`。
- 注意：CNNVD 不在 `ETL_SOURCES` 里，写了也不生效。
- **这个子命令没有 `--allow-remote`**（其余写库命令都有）：它直接按 `DATABASE_URL` 连库。安全开关是 `ETL_IMPORT_ENABLED`——显式设为 `0`/`false`/`off`/`no` 时导入被拒绝（与定时抓取相互独立，关掉自动同步不影响一次性导入）。

### 10.4 AVD：可选补充源，默认关闭

`ETL_AVD_ENABLED` 默认为 `false`。AVD（阿里云漏洞库）是**可选补充源**：

- 抓取阿里云漏洞库的公开列表页（`/nvd/list` 与 `/nonvd/list`），不抓详情页；列表页挂了阿里云风控，未签名的请求只会拿到 JS 挑战页——适配器用纯 Go 现算风控签名（`internal/etl/adapters/avd/waf`），不需要浏览器也不需要 Cookie；
- 分页翻页是**增量**的：抓取进度记在 `sync_state.cursor` 里，一轮同步封顶 2000 页（约 6 万条），下一轮接着上次的页码继续；
- 抓到 CVE 的条目以 **CVE 编号作为主编号**入库，与 NVD / cvelistV5 的同一条漏洞合并成一行，来源编号（AVD-xxxx）保留在来源明细里，可与 CVE 互相钻取；
- **失败静默跳过**：抓不到、站点报错、页面结构变化，都不报错也不影响其它来源，本轮该源贡献 0 条；失败原因写在 `sync_state.cursor` 的 `avd_note` 里，运维界面能看到；
- 抓取周期由 `ETL_AVD_CRAWL_INTERVAL`（默认 `24h`）单独控制；管理员在运维界面手动点同步、或执行 `diting sync --source avd` 时**不受周期限制**；
- 开着不影响主流程，但会定期访问第三方站点——如果你的部署环境不允许对外抓取，就保持关闭。

详见 `docs/etl/avd.md`。

### 10.5 速率限制与礼貌抓取

- NVD 强烈建议配置 `ETL_NVD_API_KEY`。
- 请把 `ETL_USER_AGENT` 改成带自己联系方式的值。
- 各源的增量机制与限流细节见 `docs/etl/{cvelistv5,nvd,osv,avd}.md`。

### 10.6 多实例部署与启动自愈

**多个谛听实例可以连同一个数据库**（反向代理多后端、主备、灰度并行）。同一来源在任意时刻只会有一个实例在同步，靠 PostgreSQL advisory lock 保证：

- 锁的键是 `diting:etl:<来源>`（哈希后取 advisory lock），**跨实例有效**：拿不到锁的那一轮直接跳过（定时调度记日志「被其它进程的同步占用，本轮跳过」；手动触发返回 409）。
- 锁是**会话级**的：进程退出时会话销毁，锁随之释放，不会留下「卡住」的锁。

**「同步中」的判定口径是锁，不是数据库里的状态值。** 进程被 kill / 断电时，那一轮同步来不及收尾：`sync_runs` 里会留下一行 `status='running'`，`sync_state.last_status` 也停在 `'running'`。现在：

- 界面只在**真的有活跃会话持有该来源的锁**时才显示「同步中」。只剩残留行时，界面显示「失败」并注明「同步被中断（进程退出），未正常收尾」，手动触发也不再被 409 挡住；
- **启动自愈**：服务启动时会把「`started_at` 早于本次启动、且没有任何实例持锁」的残留 `running` 行收尾为 `failed`（补 `finished_at` 与原因），`sync_state.last_status` 一并改为 `failed`。收尾在持有该来源锁的同一条连接上完成，因此**不会误伤另一个实例正在跑的同步**。启动日志里会写明收尾了哪些来源；
- `sync_state.last_error` 保留原有的失败原因（例如 NVD 的超时），不会被「中断」覆盖；
- **增量进度不丢**：游标每抓完一个窗口就落库，重启最多丢一个窗口的进度。

排查提示：界面长时间显示「同步中」时，先确认是否真有实例在跑（例如 `ps` 看谛听进程、或看有没有实例正持有 `diting:etl:<来源>` 的锁）。若所有实例都没在跑，那就是残留状态——重启服务即会被自愈收尾。

---

## 11. 语义检索与向量（可选）

不配置 Embedding 时谛听功能完整，检索是纯工程模式（别名 + trigram + 版本区间）。

### 11.1 配置

两种方式，**库中设置优先、环境变量兜底**：

- 界面：`/admin/settings` → 「向量服务」分组 → 填地址 / 令牌 / 模型 / 超时 → 保存 → 点「测试连通」；
- 环境变量：`EMBEDDING_BASE_URL` 等。

保存后 30 秒内生效（设置读取有 30 秒缓存）。

敏感项（API Key）存库用 AES-GCM 加密，接口只回显「是否已配置」与末尾提示，**不回显明文**。

### 11.2 回填

**服务启动后会自动消费待办队列**：ETL 同步入库的新漏洞会排进 `embedding_jobs`，
`serve` 启动后常驻消费者会把队列里已有的待办消化掉，不需要再手工跑命令。

- 消费范围**只限队列里已有的待办**（`status='pending'`）。服务启动**不会**把所有还没向量的漏洞批量入队
  ——那是 `embedding backfill` 命令的职责，全量入队会一次性打爆向量服务。
- 已判 `failed` 的任务**不自动重排**（避免坏数据无限重试），需要时用 `--retry-failed` 手工捞回。
- 进程被强杀时卡在 `processing` 的僵尸任务会在服务启动时被重排回 `pending`
  （超过 10 分钟未更新的才算僵尸），否则它们永远不会被消费，「回填是否完成」的判据（待办+处理中=0）也永远不成立。
- 队列空时消费者按 `EMBEDDING_BACKFILL_IDLE_INTERVAL`（默认 5 秒）轮询，不忙转。

开关与调参（全部为环境变量）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `EMBEDDING_AUTO_BACKFILL` | `true` | 设为 `false`（或 `0`）关闭自动消费；关闭后仍可手工 `embedding backfill` |
| `EMBEDDING_BACKFILL_WORKERS` | `4` | 并发消费数 |
| `EMBEDDING_BACKFILL_BATCH` | `32` | 单个消费者每轮取的任务条数 |
| `EMBEDDING_BACKFILL_MAX_ATTEMPTS` | `3` | 单条任务的重试上限，超过记 `failed` |
| `EMBEDDING_BACKFILL_BACKOFF` | `10s` | 失败重试的退避时长 |
| `EMBEDDING_BACKFILL_IDLE_INTERVAL` | `5s` | 队列无进展时的轮询间隔 |

> 没配置向量服务（`embedding.base_url` 为空）时自动消费不会启动——没有可用的 Embedder，
> 语义检索本来就处于降级态；此时启动日志会打印「未配置向量服务，自动消费不启动」。

需要一次性大批量回填（例如首次导入历史数据、或换维度重建后）时，仍用独立命令：

```bash
./diting embedding backfill --allow-remote --batch 32 --workers 4
```

- 可重入、可中断（`Ctrl-C` 后再跑会接着来）；`--limit` 限制单轮处理条数。
- 吞吐实测：500 条 / 6 秒 ≈ **92.8 条/秒**；全量 68 万条约需 2 小时（实测速率 48–93 条/秒，随模型服务负载浮动）。
- 失败重试上限 3 次，超过记 `failed`；失败任务带**退避**（`--backoff`，默认 10 秒），避免上游抖动时整批被判死。
- `--retry-failed` 把已判失败的记录重新排队（会清零重试次数）。
- 进度：`GET /api/v1/etl/backfill` 或 `/admin/etl` 的回填卡片。

> **回填未完成时语义检索会降级**：结果里 `degraded=true`、`degraded_reason=embedding_rebuilding`，结构化结果照常返回。

### 11.3 换维度重建

`embedding.dim` 在设置页是**只读**的——改维度必须重建：

```bash
./diting embedding rebuild --dim 1024 --allow-remote
```

重建会丢弃全部已有向量、把列类型改成 `vector(N)`、重建 HNSW 索引并把待办队列重置为 pending，需要重新全量回填。过程用 advisory lock 串行化。

服务启动时会做维度一致性检查：不一致只打印告警并提示重建命令，**不拦启动**（检索仍可降级为纯工程模式）。

### 11.4 降级原因对照

| `degraded_reason` | 含义 | 处理 |
| --- | --- | --- |
| `embedding_not_configured` | 没配向量服务 | 配 `/admin/settings` 或环境变量 |
| `embedding_unavailable` | 模型服务报错 | 查服务状态与 `ai.proxy` |
| `embedding_timeout` | 超时 | 调 `EMBEDDING_TIMEOUT` |
| `embedding_rebuilding` | 回填/重建未完成 | 等回填跑完（`/admin/etl` 看进度） |
| `rerank_not_configured` / `rerank_timeout` / `rerank_error` | Rerank 相关 | 开了「结果重排」但重排服务没配、调用超时或调用失败；此时结果保留原排序 |

---

## 12. 磁盘预算与容量估算

### 12.1 实测基线

以下为**真实库实测**（68 万漏洞 / 80.8 万条来源明细 / 197 万条受影响产品 / **68 万条已全部向量化**，2026-12-06）：

| 对象 | 实测大小 |
| --- | --- |
| 整库（回填前） | **6.7 GB** |
| `vulnerability_sources`（含 raw JSONB 与索引） | 3.0 GB |
| `vulnerabilities`（堆 589 MB + 索引 2.1 GB） | 2.7 GB |
| `affected_products` | 744 MB |
| `product_aliases` | 137 MB |
| `embedding_jobs` | 130 MB |
| 索引 `idx_vuln_text_trgm` | 679 MB |
| 向量列 `embedding`（68 万行 × 1024 维 float4） | **2.60 GB** |
| 索引 `idx_vuln_embedding`（HNSW，68 万行） | **5.15 GB** |

### 12.2 向量带来的增量

- **向量列**：1024 维 float4 = 4.1 KB/行 → 68 万行实测 **2.60 GB**。
- **HNSW 索引**：9.9 万行时 760 MB（≈7.9 KB/行，含索引内向量副本与层间链接）；全量 68 万行实测 **5.15 GB**（≈7.6 KB/行），与线性外推基本吻合，按 **5–6 GB** 预留。

回填耗时参考：68 万条全量回填约 **5 小时 20 分**（平均约 24 条/秒，8 并发、批量 4 条/请求）。

检索性能与召回质量见 [§16 检索性能实测](perf/hnsw-benchmark.md)。

### 12.3 容量规划

| 场景 | 预计库大小 | 建议预留磁盘 |
| --- | --- | --- |
| 不启用语义检索（纯工程） | 6.5–7 GB | 15 GB |
| 启用语义检索并回填完成 | **12–15 GB** | **25 GB** |
| 再加 1 年增量（按每天 500 条新漏洞） | +1–2 GB/年 | 30 GB |

其余开销：WAL 与 autovacuum 的临时空间建议再留 20%。备份文件按 §14 计算（整库压缩后约 2–3 GB）。

### 12.4 容量监控

```sql
SELECT pg_size_pretty(pg_database_size(current_database()));
SELECT relname, pg_size_pretty(pg_total_relation_size(relid))
  FROM pg_catalog.pg_statio_user_tables
 ORDER BY pg_total_relation_size(relid) DESC LIMIT 10;
```

---

## 13. 审计表容量与保留

`audit_logs` 表结构：`id BIGSERIAL` / `user_id`（用户删除后置 NULL）/ `mcp_token_id`（令牌删除后置 NULL）/ `action` / `detail JSONB` / `ip INET` / `created_at`，另有 3 个索引（按用户、按令牌、按时间）。

- 单行含索引约 **300–600 B**（`detail` 里塞了完整请求参数时会更大）。
- 空表 40 KB。

| 写入量 | 每天 | 一年 | 五年 |
| --- | --- | --- | --- |
| 100 条/天（几人工操作） | ≈ 50 KB | ≈ 18 MB | ≈ 90 MB |
| 1,000 条/天（有人用 MCP 检索） | ≈ 0.5 MB | ≈ 180 MB | ≈ 900 MB |
| 10,000 条/天（MCP 高频调用） | ≈ 5 MB | ≈ 1.8 GB | ≈ 9 GB |

**保留策略建议**：v1.0 不做自动清理（设计决策 D15），由运维定期归档：

```sql
-- 归档 180 天前的审计（先导出再删）
DELETE FROM audit_logs WHERE created_at < now() - interval '180 days';
```

> 删审计前请先导出留存；审计是追溯的唯一来源，删了就没了。按上表，1,000 条/天保留一年也只有约 180 MB，通常不需要急着清理。

---

## 14. 备份与恢复

### 14.1 备份

```bash
pg_dump -Fc -d "$DATABASE_URL" -f /opt/diting/backups/diting-$(date +%F).dump
```

- 建议每日一次，保留 7 份。
- 压缩后整库约 2–3 GB（原始 6.7–15 GB）。
- **不要只备堆表**：索引重建很慢，`pg_dump` 自带索引定义，别手工只导表。

### 14.2 恢复

```bash
pg_restore -d "$DATABASE_URL" --clean --if-exists /opt/diting/backups/diting-2026-12-06.dump
```

恢复后校验：

```bash
./diting migrate --allow-remote      # 应提示无待应用迁移
curl -sS http://127.0.0.1:9191/healthz
```

### 14.3 恢复后要复查的东西

- `schema_migrations` 与实际表结构是否一致（不一致说明备份与当前代码版本不同步）。
- `embedding_jobs` 里有没有大量 `failed`（上游模型服务当时可能不可用）——用 `diting embedding backfill --retry-failed` 重排。
- `mcp_tokens` 的吊销状态、审计事件是否完整。

---

## 15. 监控与健康检查

| 手段 | 用途 |
| --- | --- |
| `GET /healthz` | 存活 + 数据库连通性（不鉴权）。返回 503 即数据库不可用。 |
| `GET /api/v1/etl/sources` | 各来源最近同步状态与失败原因（仅 admin）。 |
| `GET /api/v1/etl/backfill` | 向量回填进度（仅 admin）。 |
| `GET /api/v1/audit-logs` | 审计查询（仅 admin），可按动作与时间过滤。 |
| 进程日志 | `LOG_LEVEL=info` 起步；ETL 失败、维度不一致、设置变更都会打日志。 |

建议的监控项：healthz 连续失败、磁盘可用空间 < 20%、`audit_logs` 里 `etl.sync_failed` 事件数突增、`embedding_jobs` 的 `failed` 数量非零。

---

## 16. 升级流程

```bash
# 1. 备份
pg_dump -Fc -d "$DATABASE_URL" -f /opt/diting/backups/pre-upgrade-$(date +%F).dump

# 2. 换二进制（停 → 换 → 起）
systemctl stop diting && install -m 755 diting-new /opt/diting/diting && systemctl start diting

# 3. 迁移（serve 启动时会自动执行，也可显式跑）
./diting migrate --allow-remote

# 4. 验收
curl -sS http://127.0.0.1:9191/healthz
```

- `serve` 启动时自动执行未应用的迁移；迁移是顺序、幂等、带校验和的。
- **已发布的迁移文件不可修改**——改结构一律新增文件，并在 `docs/db/` 留等价升级脚本。
- 版本号规则见仓库 `AGENTS.md`：修 bug / 加小功能升修订号，加完整模块升次版本号，不升主版本号；推送远程时需升版本号、打同版本 tag。

---

## 17. 故障排查

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| 启动报 `WEBAUTHN_RP_ORIGIN ... 必须与 PUBLIC_ORIGIN 一致` | 两个 origin 不一致 | 改成同一个值 |
| 登录页没有「使用 Passkey 登录」按钮 | Passkey 未启用：浏览器不支持 WebAuthn，或 `WEBAUTHN_RP_ID` 配成了 IP / 与实际访问域名不一致 | 看 `GET /api/v1/auth/passkey/status` 的 `available` 与 `reason`；把 RP ID 改成浏览器地址栏里的域名 |
| 迁移报 `type "vector" does not exist` | 没装 pgvector | 超级用户装 `CREATE EXTENSION vector` |
| 迁移报 `column does not have dimensions` | HNSW 建在无维度列上 | 确认迁移顺序完整（0007 必须在前面） |
| 写操作返回 403 `csrf_failed` | 缺 `X-DiTing-Request: 1` 或 Origin 不匹配 | 从 `PUBLIC_ORIGIN` 发请求，带上该头 |
| 登录后立刻被踢出 | `must_change_password` 未过 | 先调 `POST /api/v1/profile/password` 改密 |
| MCP 连上后 401 | 令牌错/已吊销；或 Origin 不在允许列表 | `diting mcp-token list` 看状态；检查 `MCP_ALLOWED_ORIGINS` |
| 检索没有语义增强 | 没配向量服务 / 回填未完 / 模型服务不通 | 看结果里的 `degraded_reason`，对照 §11.4 |
| 检索慢（keyword-only 路径） | 关键字过滤已改为 ILIKE 子串包含并命中 trigram 索引（真库实测 keyword='nginx' 约 22ms）；但关键字过宽（单个常见词）时命中集本身就大，扫描成本随之上升 | 用「产品名 + 版本」路径；关键字尽量用更具体的词；语义检索开启后可显著改善 |
| `diting` 报 `read-only file system` | Go 缓存目录不可写 | `export GOCACHE=/tmp/gocache` |
| 远程库操作被拒 | 未加 `--allow-remote` | 加上，并确认目标库无误 |

---

## 18. 上线安全清单

- [ ] `.env` 权限 600，且不在版本库里
- [ ] `OTP_ENCRYPTION_KEY` 是随机 32 字节，不是示例值（**换密钥会导致已存密文无法解密**）
- [ ] `PUBLIC_ORIGIN` / `WEBAUTHN_RP_ORIGIN` / `WEBAUTHN_RP_ID` 三者一致且是域名不是 IP
- [ ] TLS 已启用且 `SESSION_COOKIE_SECURE=true`
- [ ] 初始化令牌已从 `.env` 移除或改成强随机值
- [ ] 系统唯一账号的密码已改过
- [ ] MCP 令牌按用途命名，明文已保存到客户端配置（**明文无法再查**）
- [ ] 反代未信任任何 `X-Forwarded-For`（服务端也不信任）
- [ ] 数据库账号权限最小化；`vector` 扩展由超级用户安装
- [ ] 磁盘预留 ≥ 25 GB（启用语义检索时）
- [ ] 备份策略已生效并**验证过恢复**
- [ ] `ETL_USER_AGENT` 已改成自己的联系方式
- [ ] 模型服务指向内网（或明确接受查询文本出内网的风险）


