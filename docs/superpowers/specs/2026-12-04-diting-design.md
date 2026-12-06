# 谛听 (DiTing) 设计文档

- 日期：2026-12-04
- 状态：**待审批**（审批通过前不写任何产品代码）
- 对应需求：`docs/DiTing-PRD.md` v2.1
- 仓库现状：仅有 PRD 一个文件；尚未 `git init`

---

## 1. 意图与背景

谛听要解决的问题：安全工程师、运维、研发负责人和合规审计人员需要在内网回答一个问题——"某个软件某个版本有没有漏洞"。漏洞信息散落在 cvelistV5、NVD、OSV、CNNVD 等多个库，字段口径不一、编号体系不同、版本区间表达方式各异。产品要在纯本地环境里把多源数据归一，提供"关键字 + 语义"双模检索，并把同一套检索能力同时交给 Web 界面和 AI Agent（MCP）。

为什么现在做：PRD v2.1 已经锁定了技术栈、里程碑和验收表，但留了几类空白——漏洞侧数据模型完全缺失（PRD 第 5 节只有 4 张认证表）、MCP 规范细节只写了 4 条、部署形态与端口互相冲突、认证细节（用户来源、二次因子策略、令牌管理）未定。本文档把这些补齐，并明确记录与 PRD 的偏差。

成功的样子：内网部署一个 Go 进程加一个 PostgreSQL，用固定域名打开 `http://diting.internal:9191` 登录后能查到漏洞；同一个进程的 `/mcp` 能被 MCP Inspector 用一个 Bearer Token 连上并调用工具；不配置任何 AI 模型时系统功能完整、检索结果不打折。

## 2. 目标 / 非目标 / 反目标

**目标**

- G1 多源 ETL 每日自动同步，落库成功率 ≥99%，任一源故障不阻塞其他源。
- G2 纯工程检索（别名映射 + pg_trgm + 版本区间）P95 ≤500ms，完全不依赖 AI 模型。
- G3 可选向量检索（P95 ≤800ms）与可选 Rerank（3s 超时自动降级）；未配置或故障时无感回退并显式标记。
- G4 认证内建：密码（Argon2id）+ TOTP + Passkey（支持无用户名登录）+ 恢复码；会话与审计完整。
- G5 MCP 服务层自研，对齐 2026-07-28 无状态规范，JSON 响应，Bearer Token 认证，工具调用可审计。
- G6 单端口单进程交付，部署文档足够让内网运维独立上线。

**非目标（v1.0 不做）**

- 公网 SaaS、多租户隔离、SSO / LDAP / OIDC 登录。
- 漏洞管理工单、资产测绘、告警推送。
- MCP 的 SSE 流式响应、subscriptions、MRTR/elicitation、resources、prompts、logging、legacy `initialize` 握手。
- 自助注册（首个用户为 admin，之后仅 admin 创建）。
- OAuth 2.1 授权服务器（见 4.3 与 15.1）。
- 离线导入通道（本地数据包上传 / 异地抓取后导入）。部署环境可出网（D10），v1.0 不做。

**反目标（做成这样即使功能跑通也算失败）**

- 运行时主链路（检索、认证、页面、MCP）在**默认配置**下依赖外网或云端 AI 服务。ETL 抓取按 D10 允许出网（可经代理，D20）；模型服务允许由管理员显式配置为外部地址（D16），但无论怎么配，未配置 / 不可用 / 超时都必须无感回退纯工程模式。
- 未配置 Embedding/Rerank 时系统不可用，或检索结果变差却不告知调用方。
- 认证凭证明文落库；MCP 工具调用无法追溯到具体令牌与用户。
- MCP 只在自测脚本里能连，标准客户端连不上。

## 3. 约束

**PRD 已锁定（用户未要求改动）**

Go + Gin；自研 Streamable HTTP MCP 对齐 2026-07-28；PostgreSQL + pgvector（HNSW，`vector_cosine_ops`，m=16，ef_construction=64）；Next.js App Router + shadcn/ui Base UI preset，禁止 `@radix-ui/*`；Passkey `github.com/go-passkeys/go-passkeys`；TOTP `github.com/pquerna/otp`（secret 用 AES-GCM 加密）；Argon2id（time=3，memory=64MB，threads=4）；`github.com/gocolly/colly` 仅用于 HTMLSourceAdapter；Embedding/Rerank 通过本地独立服务的 REST 调用。

**用户已确认的决策（2026-12-04）**

| 编号 | 决策 |
|---|---|
| D1 | 共用一个端口，默认 9191；Go 同时提供页面、REST、MCP |
| D2 | 前端查询走 REST；MCP 只服务其他 AI Agent 客户端 |
| D3 | MCP 只实现 2026-07-28；M1 用 MCP Inspector 实测，不通再单独立项做 legacy 兼容层 |
| D4 | 漏洞数据模型与版本匹配语义由本设计确定（见 6） |
| D5 | 无自助注册：首个用户为 admin，之后仅 admin 创建/禁用用户；`users` 带 `role`；登录限流 |
| D6 | MCP 使用独立的 Bearer Token，可配置名称与令牌；**不走用户登录换 JWT** |
| D7 | Passkey 支持无用户名登录（discoverable credentials） |
| D8 | 前端静态导出，由 Go 托管；开发期 Next.js 跑 3000，把 `/api`、`/mcp` 代理到 9191 |
| D9 | MCP 令牌存数据库，admin 在界面创建/吊销，明文只显示一次；审计能落到令牌 |
| D10 | 部署环境可出网：ETL 直连 cvelistV5 / NVD / OSV 三源；**CNNVD 走管理员手工导入官方 XML 包**（站点接口需前端签名，不做逆向抓取），见 D21 |
| D11 | 首次导入为全量历史；OSV 只接主流生态：npm、PyPI、Go、Maven、Debian、Alpine |
| D12 | 规模基线：十几人并发、4C8G、保留全部来源的 raw JSON（磁盘预算 5–15 GB）；G2/G3 的 P95 以此为测 |
| D13 | 用户通过单一固定域名访问（内网 DNS 或 hosts）；不支持 IP 或多域名，Passkey 依赖此前提 |
| D14 | Embedding / Rerank 客户端按 OpenAI 兼容接口实现（`POST /v1/embeddings`、`POST /v1/rerank`）；具体模型与维度后定，向量列在 M2 按配置维度创建 |
| D15 | 审计日志在 M3 提供只读查询接口与 admin 页面；v1.0 不做自动清理，部署文档给出容量估算 |
| D16 | 提供系统设置界面：Embedding / Rerank 的 API 地址、令牌、模型、超时等可在页面配置（admin） |
| D17 | admin 可在界面重置他人密码 |
| D18 | 抓取频率与 User-Agent 可在页面配置（同步间隔、AVD 开关与间隔、UA），无需重启 |
| D19 | 首次全量向量回填必须在上线前完成；进度可见，未完成不算交付 |
| D20 | 支持配置 HTTP / SOCKS5 代理，用于漏洞源抓取与外网模型 API 请求 |
| D21 | CNNVD 不做逆向自动抓取（站点需前端签名），改为管理员手工导入官方 XML 包（`diting import cnnvd`）；M1 自动同步源为 cvelistV5 / NVD / OSV 三源 |

**环境约束**：纯本地内网闭环；依赖极简——不引入消息队列、Redis、外部调度器、Node 常驻进程。

**本设计自行决定（未经用户确认，可推翻）**

| 编号 | 决定 | 理由 |
|---|---|---|
| C1 | `primary_id` 回退链：CVE > CNNVD/CNVD > 源自身 ID（GHSA/OSV/AVD）；`is_domestic_only` 只在"来源为国内源且无任何 CVE 关联"时为真 | 大量 OSV/GHSA 记录永远没有 CVE，按字面规则会违反 NOT NULL 或误标成国内专属 |
| C2 | 记录生命周期：主表加 `status`（active/withdrawn/rejected）；`primary_id` 可变；新增重键与合并流程；默认检索排除非 active 记录 | 源会撤回记录，也会在已有记录上补 CVE；不处理就会出现同一漏洞两行，或日后只能靠数据迁移修正 |
| C3 | 别名词典不单独下载：从已入库数据派生（NVD CPE 的 vendor/product + 国内源的产品名）+ 仓库内小型人工种子；支持中文软件名查询 | 避免新增外部依赖与首次运行下载；中文名本来就在国内源里 |
| C4 | 首次启动需 bootstrap token 才能创建首个 admin；提供 `diting admin reset-password` 本机破窗命令（界面重置他人密码见 D17，CLI 仍保留用于 admin 自身锁死） | 否则内网第一个访问者即成为 admin；admin 丢失全部凭据后实例无法恢复 |
| C5 | 导出为同步流式响应，单次上限 50,000 行；字段映射模板存 `export_templates` 表并提供管理界面 | 全量导出无法同步返回；模板复用是合规场景的常态 |
| C6 | 登录限流以账号为主（5 次 / 15 分钟），IP 维度阈值更高（1 小时 20 次）；会话有效期可配置 | 共享 NAT 下按 IP 限流会锁死整个团队 |
| C7 | 代理分两个独立设置：`etl.proxy`（抓取）与 `ai.proxy`（模型 API），各自可选，留空即直连；支持 `http`/`https`/`socks5`/`socks5h`（Go 标准库 `http.Transport.Proxy`，无新依赖） | 两类流量的出网策略通常不同；合并成一个开关会让"模型走内网、抓取走代理"无法表达 |
| C8 | 向量维度在设置页**只读**；改维度必须走"重建向量索引"维护操作（drop 索引 → alter 类型 → 清空 `embedded_at` → 全量重排），期间语义检索降级并标记 `embedding_rebuilding` | 维度写死在设置里会被随手改掉，导致索引与数据不一致；改维度本质是一次迁移 |
| C9 | admin 重置他人密码时**生成一次性临时密码**并置 `must_change_password`，不允许 admin 直接指定新密码 | 否则 admin 会知道他人密码；临时密码强制改密保证只有本人知道最终密码 |

## 4. 方案取舍（Approaches）

### 4.1 部署拓扑

- **A（采用）单端口单进程**：Go 托管 Next.js 静态导出 + `/api/v1` + `/mcp`。运维只开一个端口；同源让 CORS、CSRF、WebAuthn origin 三件事同时变简单；符合依赖极简。代价：前端改动要重新导出并随二进制打包（`embed.FS`）。
- B 前后端分离双端口（3000 + 9191）：生产要两个进程加反代，还要处理跨域 Cookie 与多 origin 的 WebAuthn。与 D1 冲突。
- C 前端 SSR：需要 Node 常驻进程，违背依赖极简。

**数据库形态（2026-12-04 确定）**：使用项目自有的 **PostgreSQL 实例**（示例地址 `127.0.0.1:5436/diting`，实际地址写在仓库本地 `.env` 中，不提交；账号 `diting`，口令同样不提交）。因此：

- **不再提供 docker compose / 容器编排**，仓库中的 `deploy/docker-compose.yml` 已删除；部署文档与运维流程都按「已有远程库」来写，不要出现 `docker compose up` 之类的步骤。
- **本地开发用 `.env`**：复制 `.env.example` 为 `.env`，填入 `DATABASE_URL` 与 `OTP_ENCRYPTION_KEY` 等实际值；`.env` 不提交到仓库。`make test` 与 `make migrate` 会在 `.env` 存在时自动加载它。
- **集成测试用独立 schema 隔离**：远程账号没有 CREATEDB 权限，无法建独立测试库，因此测试在应用库内建独立 schema `diting_test_<pid>_<unixnano>`，连接池 `search_path` 设为 `<schema>, public`，测试结束 `DROP SCHEMA ... CASCADE`。已知风险：`public` 必须留在 `search_path` 里才能解析 `pg_trgm` / `vector` 的扩展对象，因此测试代码**禁止硬编码 `public.` 前缀**，一律使用不带前缀的表名，让它落在测试 schema 中。
- **扩展**：`pg_trgm` 是 trusted 扩展，账号可自行安装，统一装在 `public`；`vector` 需超级用户安装，由用户在 M2 之前手动安装，需要它的测试在扩展缺失时跳过。
- **应用表暂不建到 `public`**：DDL 变更需用户审核后执行，等迁移全部写完再一次性创建；每次结构变更都要在 `docs/db/` 目录留一份与 Go 迁移同步的升级脚本。

### 4.2 MCP 兼容范围

- **A（采用）只实现 2026-07-28（modern）**：无状态、每请求自带 `_meta`，与 PRD 目标一致。
- B 同时实现 legacy `initialize`（dual-era）：规范允许，但引入会话状态和两套错误语义；等 M1 实测发现真实客户端不兼容再单独立项。

### 4.3 MCP 认证

- **A（采用）静态命名 Bearer Token**：DB 存 SHA-256 哈希，admin 在界面创建/吊销。简单、可吊销、可审计，符合 D6。
- B 用户登录后签发短期 JWT：与 D6 冲突，且要求 Agent 客户端走登录流程。
- C OAuth 2.1 + RFC9728 元数据：规范推荐路径，但需要授权服务器与客户端注册机制，v1.0 不做。
- **A 的代价（必须写进部署文档）**：MCP 授权规范对 HTTP 传输是 SHOULD 遵循 OAuth 2.1；只支持静态令牌的服务器无法被"自动发现授权服务器"的客户端自动接入，客户端必须手工配置 `Authorization: Bearer <token>`。401 响应**不带** `resource_metadata` 参数，否则客户端会去发现一个不存在的授权服务器。

### 4.4 漏洞数据模型

- **A（采用）规范化主表 + 多源明细 + 受影响产品 + 别名表**：一条漏洞一行；每个源的原始记录挂在明细表并保留 raw JSON，导出时编号映射可追溯。代价：写入路径更复杂，需要明确的合并策略（6.4）。
- B 单宽表（一源一行，查询时去重）：实现快，但跨源去重、编号追溯、版本语义都难做，违反"多源归一"。
- C 每源独立表 + 视图 union：索引与性能差。

### 4.5 版本匹配

- **A（采用）保留源原文 + 结构化区间（引入/修复版本）+ 匹配方式标注（exact / range / unknown）**：可解释、可回溯。
- B 只做字符串包含或前缀：最简，但 semver 与 CPE 区间会误报。
- A 的代价：要实现 semver 比较与 CPE 区间解析；无法解析时必须返回 `version_match=unknown`，并在前端提示"版本未能校验"。

### 4.6 二次因子

- **A（采用）** 密码为第一因子；TOTP 或 Passkey 为可选第二因子；Passkey 亦可独立登录（usernameless）；恢复码兜底。
- B 强制 TOTP：与 PRD"可选启用"冲突。
- C 强制 Passkey：内网设备未必支持。

### 4.7 MCP 令牌管理

- **A（采用）数据库 + 管理界面**（`mcp_tokens`，SHA-256 哈希，明文只显示一次）。
- B 配置文件静态令牌：无法吊销、无法审计到人，改动要重启。

**实现落点（2026-12-04）**：M1 阶段管理界面尚未提供（前端在计划 2），令牌铸造走命令行
`diting mcp-token create --name <名称> [--user <用户名>]`（`cmd/diting/cmdtoken.go` +
`internal/mcp/tokens.go`），`diting mcp-token list` 只显示前缀、创建时间、最后使用时间与吊销状态。
前端就绪后同一能力以 §9 的 `GET/POST /mcp-tokens`、`DELETE /mcp-tokens/{id}` 暴露，命令行保留作为破窗手段。

### 4.8 ETL 调度

- **A（采用）进程内 ticker + PostgreSQL advisory lock 互斥**，`sync_state` 记录游标。零额外依赖。
- B 外部 cron / Airflow：多一个运维组件。

## 5. 系统架构

```
浏览器 ──HTTP──────► :9191 ┌──────────── Go 进程 (diting) ─────────────┐
                           │ Gin 路由                                    │
AI Agent ──POST /mcp─────► │  ├─ /mcp       → mcp.Transport (http.Handler)│
                           │  ├─ /api/v1/*  → api handlers（session 鉴权）│
                           │  ├─ /*         → embed.FS 前端静态资源       │
                           │  └─ /healthz                                 │
                           │ service 层：search / etl / auth / audit      │
                           └──────┬──────────────────────────┬────────────┘
                                  │ pgxpool                  │ HTTP
                     PostgreSQL 18.3 + pgvector        Embedding / Rerank
                     （漏洞、认证、审计、队列）        （可选，本地 REST）
```

- 单进程、单端口：`BIND_ADDR` 默认 `127.0.0.1:9191`。内网多用户访问通过反向代理暴露；反代必须保留原始 `Host`（WebAuthn 与 Origin 校验依赖它），且对外只暴露**一个固定域名**（D13）。
- MCP handler 实现 `http.Handler`，用 `gin.WrapH` 挂载，MCP 逻辑不依赖 `gin.Context`（PRD 要求）。核心抽象 `HandleJSONRPC(ctx, req) (*JSONRPCResponse, error)`；HTTP 层负责头校验、认证、状态码与 JSON 响应。
- REST 与 MCP 工具调用**同一个** `search.Service`，保证两处结果与降级标记完全一致。

**目录结构**

```
cmd/diting/main.go            启动、配置、优雅退出；子命令 serve（默认）/ setup-token / admin reset-password / migrate / embedding backfill
internal/config/               配置加载与校验
internal/store/                pgxpool、迁移执行、事务辅助
internal/domain/               领域模型与常量
internal/auth/                 password / totp / passkey / session / token / ratelimit
internal/audit/                审计写入
internal/etl/                  SourceAdapter、pipeline、scheduler
internal/etl/adapters/api/     cvelistv5 / nvd / osv / cnnvd
internal/etl/adapters/html/    avd（colly）
internal/search/               structured / vector / rerank / service
internal/api/                  Gin handlers、middleware、DTO
internal/mcp/                  jsonrpc 核心、transport、tools、meta
internal/web/                  embed 前端产物
migrations/                    顺序 SQL 迁移
web/                           Next.js（output: 'export'）
docs/db/                       数据库升级脚本（与 Go 迁移同步，按版本号命名）
docs/                          PRD、本设计、部署文档
```

> 注：原先的 `deploy/`（docker-compose.yml）已随「改用自有远程数据库」删除，不再提供容器编排。

## 6. 数据模型

数据库扩展：`vector`、`pg_trgm`（PG 16+，`gen_random_uuid()` 为内置）。迁移为顺序 SQL 文件，由进程启动时在事务中执行并记录在 `schema_migrations`。

### 6.1 认证与审计

```sql
CREATE TABLE users (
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

CREATE TABLE sessions (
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
CREATE INDEX idx_sessions_user ON sessions(user_id) WHERE revoked_at IS NULL;

-- 二次因子与 WebAuthn 的短期挑战（go-passkeys 只做验证，challenge 由本服务签发并存储）
CREATE TABLE auth_challenges (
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

CREATE TABLE user_passkeys (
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
CREATE INDEX idx_passkeys_user_handle ON user_passkeys(user_handle);

CREATE TABLE user_recovery_codes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,                  -- SHA-256
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    used_at TIMESTAMPTZ,
    UNIQUE (user_id, code_hash)
);

CREATE TABLE mcp_tokens (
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

CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    mcp_token_id UUID REFERENCES mcp_tokens(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip INET,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_user_time ON audit_logs(user_id, created_at DESC);
CREATE INDEX idx_audit_logs_token_time ON audit_logs(mcp_token_id, created_at DESC);
CREATE INDEX idx_audit_logs_time ON audit_logs(created_at DESC);
```

与 PRD 第 5 节的差异：`users` 增加 `role`/`is_active`/限流字段；`user_passkeys` 增加 `user_handle`（无用户名登录必需）；`audit_logs` 增加 `mcp_token_id`/`ip` 与时间索引；新增 `sessions`、`auth_challenges`、`mcp_tokens`。`audit_logs.user_id` 改为 `ON DELETE SET NULL`，以便删除用户后仍保留审计记录（我的决定）。

### 6.2 漏洞侧

```sql
CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    primary_id TEXT NOT NULL UNIQUE,          -- 规范 ID：CVE > CNNVD/CNVD > 源自身 ID（GHSA/OSV/AVD）；可变，见 6.4
    vuln_type TEXT,                           -- 归一化类型（优先 CWE 派生，其次源提供）
    cwe_ids TEXT[],
    title TEXT,
    description TEXT,
    severity TEXT CHECK (severity IN ('critical','high','medium','low','unknown')),
    cvss_v3_score NUMERIC(3,1),
    cvss_v3_vector TEXT,
    cvss_v4_score NUMERIC(3,1),
    cvss_v4_vector TEXT,
    published_at TIMESTAMPTZ,
    modified_at TIMESTAMPTZ,
    is_domestic_only BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','withdrawn','rejected')),
    ref_urls TEXT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_vuln_sort_cvss ON vulnerabilities (cvss_v3_score DESC NULLS LAST, published_at DESC);
CREATE INDEX idx_vuln_sort_published ON vulnerabilities (published_at DESC);
CREATE INDEX idx_vuln_type ON vulnerabilities (vuln_type);
CREATE INDEX idx_vuln_status ON vulnerabilities (status);
CREATE INDEX idx_vuln_text_trgm ON vulnerabilities USING GIN ((coalesce(title,'') || ' ' || coalesce(description,'')) gin_trgm_ops);

CREATE TABLE vulnerability_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    source TEXT NOT NULL,                     -- cvelistv5 | nvd | osv | cnnvd | cnvd | avd
    source_id TEXT NOT NULL,                  -- 源内 ID：CVE ID / NVD id / GHSA / CNNVD 编号 / AVD 编号
    raw JSONB NOT NULL,                       -- 原始记录，导出与追溯用
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source, source_id)
);
CREATE INDEX idx_vuln_sources_vuln ON vulnerability_sources(vulnerability_id);
CREATE INDEX idx_vuln_sources_source_id ON vulnerability_sources(source_id);

CREATE TABLE affected_products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    vendor TEXT,                              -- 归一化小写
    product TEXT NOT NULL,                    -- 归一化小写
    product_display TEXT,                     -- 原文展示名
    ecosystem TEXT,                           -- OSV：npm/pypi/go/maven…；NVD 留空
    cpe TEXT,                                 -- 原始 CPE（如有）
    range_kind TEXT NOT NULL DEFAULT 'unknown' CHECK (range_kind IN ('semver','cpe','unknown')),
    version_start TEXT,
    version_start_exclusive BOOLEAN NOT NULL DEFAULT FALSE,
    version_end TEXT,
    version_end_inclusive BOOLEAN NOT NULL DEFAULT FALSE,
    version_exact TEXT,                       -- 精确受影响版本（OSV affected[].versions）
    version_range_raw TEXT NOT NULL,          -- 源原文，展示与回溯用
    UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)
);
CREATE INDEX idx_affected_product ON affected_products(product, vendor);
CREATE INDEX idx_affected_product_trgm ON affected_products USING GIN (product gin_trgm_ops);

CREATE TABLE product_aliases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alias_norm TEXT NOT NULL,                 -- 归一化：lower + 去掉空白与分隔符
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    alias_display TEXT,
    source TEXT NOT NULL DEFAULT 'seed',      -- seed | curated | derived_cpe | derived_domestic
    UNIQUE (alias_norm, vendor, product)
);
CREATE INDEX idx_alias_norm ON product_aliases(alias_norm);
CREATE INDEX idx_alias_trgm ON product_aliases USING GIN (alias_norm gin_trgm_ops);
```

向量三列（`embedding` / `embedding_model` / `embedded_at`）**不在 M1 建表**，由 M2 迁移按 `EMBEDDING_DIM` 创建（6.6），避免换模型时改动已执行的 M1 迁移。

### 6.3 ETL 状态与向量队列

```sql
CREATE TABLE sync_state (
    source TEXT PRIMARY KEY,
    cursor JSONB NOT NULL DEFAULT '{}'::jsonb,  -- 增量游标：etag / last_modified / 分页 token
    last_started_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_status TEXT,                           -- ok | failed | skipped
    last_error TEXT,
    records_total BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE sync_runs (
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
CREATE INDEX idx_sync_runs_source_time ON sync_runs(source, started_at DESC);

CREATE TABLE embedding_jobs (
    id BIGSERIAL PRIMARY KEY,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','processing','done','failed')),
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (vulnerability_id)                   -- 同一漏洞只保留一个待办任务
);
CREATE INDEX idx_embedding_jobs_pending ON embedding_jobs(status, id) WHERE status = 'pending';
```

向量队列消费用 `SELECT ... FOR UPDATE SKIP LOCKED` 批量取任务，进程内 worker 池执行，不引入外部队列。失败重试上限 3 次，之后标记 `failed` 并记录原因，不阻塞其他记录。

### 6.4 归一化与合并规则

- **`primary_id` 回退链（C1）**：CVE 编号 > CNNVD/CNVD 编号（国内源）> 源自身 ID（`GHSA-…` / OSV ID / `AVD-…`）。所有源内 ID 都记在 `vulnerability_sources`，因此任意编号都能反查到唯一漏洞。`primary_id` **允许变更**（见下方生命周期）。
- **规范 ID 的归一只有一处（2026-12-04 裁定）**：大小写归一由 `domain.NormalizePrimaryID` 承担（去首尾空白 + 只大写 `CVE-` / `CNNVD-` / `CNVD-` 前缀；`GHSA-` / OSV / `AVD-` 等视为大小写敏感的不透明 ID）。**查、写、快照三处必须共用同一口径** —— 只写不查会让小写候选命中不了库里的大写主键，导致插入撞唯一约束、整条事务回滚、记录丢失。
- **规范 ID 的取值来源（2026-12-04 裁定）**：写入侧的规范 ID **只取记录自身的 `primary_id`**；为空时才回落 `source_id`。回落时必须区分 ID 家族：属于**全局唯一家族**（`CVE-` / `CNNVD-` / `CNVD-` / `GHSA-` / `OSV-` / `AVD-`）的编号可直接作为规范 ID（跨源同名即同一漏洞，合并是正确行为）；**源内局部编号**（无已知家族前缀，如纯数字短编号）必须**加源命名空间** `"<source>:<source_id>"`（例如 `osv:12345`），否则两个来源的同号记录会被静默合并成一条不相干的漏洞。家族判定规则放在 domain 层，供 ETL 与适配器共用。
- **`source_id` 大小写敏感**：明细表 `vulnerability_sources.source_id` 保留来源原样，因此同一漏洞用两种大小写写入会产生 2 行明细（漏洞行仍是 1 行）——属预期行为。
- **命名空间形态的识别（2026-12-04 裁定）**：`primary_id` 形如 `<已知来源名>:<编号>`（来源名取自受控来源集合，如 `cvelistv5` / `nvd` / `osv` / `cnnvd` / `cnvd` / `avd`）时，表示**源内局部编号**——它**不是公开编号**，不得直接对外展示或写入合规导出。M3 导出阶段用派生列/只读视图落地 `public_id`（命名空间形态取 NULL，其余取 `primary_id`），本期不新增列。
- **身份键口径（2026-12-04 裁定）**：`vulnerabilities.primary_id` 是库内**唯一身份键**；`domain.MergeVulnerability` 返回的 `PrimaryID` 只回答"合并期选哪个候选作主键"，**不得**用于身份决策。M2 向量化、M3 导出、检索去重一律以 `vulnerabilities.primary_id` 为准。
- **适配器契约（2026-12-04 裁定）**：适配器填写的 `primary_id` 必须是**全局唯一的公开编号**（CVE / CNNVD / CNVD / GHSA / OSV / AVD 及各生态 advisory 编号）；源内局部编号只能写进 `source_id`。
- **`is_domestic_only`（C1）** = 来源属于国内源（cnnvd / cnvd）**且**没有任何 CVE 关联。OSV/GHSA 无 CVE 属于正常情况，不标记为国内专属。AVD 条目若有关联 CVE 则合并进对应 CVE 记录；无 CVE 的 AVD 打 `source=avd`，同样不计入 `is_domestic_only`（PRD 2.1）。
- 字段冲突：标题与描述按源优先级 `cvelistv5 > nvd > cnnvd > osv > avd` 取第一个非空值；CVSS 优先 NVD，缺失时用 cvelistV5；`published_at` 取最早，`modified_at` 取最晚。raw JSON 永远保留在明细表。
- 幂等：`(source, source_id)` 唯一，重复拉取走 upsert；仅当来源记录内容变化（比较 `modified` 与 raw 哈希）时才更新主表并重新入向量队列。

**记录生命周期（C2）**

- **撤回 / 拒绝**：源把记录标记为 REJECTED / WITHDRAWN，或记录从源中消失 → 主表 `status` 置为 `withdrawn` 或 `rejected`，记录保留（可追溯），写事件 `etl.record_withdrawn`。默认检索只返回 `status = 'active'`，`include_withdrawn=true` 时一并返回并在结果中标注状态。
- **补上 CVE（重键）**：原 `primary_id` 为 GHSA / AVD / CNNVD 的记录后来出现 CVE 关联 → 更新 `primary_id` 为 CVE 编号，写事件 `etl.record_rekey`。
- **两条主记录合并**：重键时若已存在同 CVE 的另一条 `vulnerabilities` 记录 → 单事务内把 `vulnerability_sources`、`affected_products`、`embedding_jobs` 改挂到保留的那一条，删除被合并行，写事件 `etl.record_merge`（含两侧 ID），并重新入向量队列。
- **实现要求**：合并与重键必须幂等、可重入（同一源记录重复处理不产生重复行）；`vulnerability_sources` 的 `UNIQUE (source, source_id)` 是这一点的硬约束。

### 6.5 版本匹配语义

- 归一化：trim、去掉前导 `v`；按 `range_kind` 选择比较器。
- `semver`：用 `golang.org/x/mod/semver`；区间语义为 `>= start` 且 `< end`（`version_end_inclusive` 为真时 `<=`）；`last_affected` 视为 `<= last`。
- `cpe`：按 `versionStartIncluding/Excluding`、`versionEndIncluding/Excluding` 做点分段比较（数值段按数值、其余按字典序）。
- `version_exact` 命中 → `version_match = exact`；**精确匹配优先于区间判定**（记录同时有 `version_exact` 与区间时先看精确值）。
- 查询版本无法解析 → 不做版本过滤，返回 `version_match = unknown`，前端提示"版本未能校验"。
- 记录 `range_kind = unknown` **且不存在 `version_exact`** → 不做版本过滤，返回 `version_match = unknown`。
- **`version_exact` 的比较口径与区间路径一致**：两端都能规范化成 semver 时按 semver 比较（预发布排在正式版之前），否则按点分段比较（数值段按数值、其余按字典序）——因此 `1.2` 与 `1.2.0` 视为同一版本，不会因写法差异误过滤掉真正受影响的产品。
- **版本匹配结果的消费方式（2026-12-04 裁定）**：检索层必须**按 `version_match` 取值分派**，不能只看布尔命中：`exact`/`range` 命中并保留；`none` 明确不命中 → **过滤掉**；`unknown` 版本信息不足 → **不得过滤**。
- **"不可解析"的判定从严**：空串、纯空白、首段非纯数字（如 `abc123`）、含通配符（`*`/`x`）的版本串都算不可解析 → `unknown`（不过滤）。规范 semver 预发布（如 `1.2.3-rc1`）**不算不可解析**，按 semver 语义精确比较。
- **`last_affected`**：视为 `<= last` 的**含端点**上界（对应 `affected_products.last_affected` 列）；与 `version_end` 同时存在时取更严格的一个。

### 6.6 向量列与维度（M2 迁移）

```sql
-- 维度取自 EMBEDDING_DIM；M1 不建这三列
ALTER TABLE vulnerabilities ADD COLUMN embedding vector(<EMBEDDING_DIM>);
ALTER TABLE vulnerabilities ADD COLUMN embedding_model TEXT;
ALTER TABLE vulnerabilities ADD COLUMN embedded_at TIMESTAMPTZ;
CREATE INDEX idx_vuln_embedding ON vulnerabilities USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);
```

启动时校验 `EMBEDDING_DIM` 与迁移中记录的维度一致，不一致则拒绝启动并提示需要执行"换维度"迁移（drop 索引 → alter 类型 → 清空 `embedded_at` → 全量重算）。因此**只需在 M2 开工前定下模型，M1 不受影响**（D14）。

### 6.7 导出模板（M3）

```sql
CREATE TABLE export_templates (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    format TEXT NOT NULL CHECK (format IN ('csv','xlsx')),
    field_mapping JSONB NOT NULL,             -- 目标列名 → 源字段路径
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 6.8 系统设置（D16 / D18 / D20）

管理员可在界面调整的运行时配置存表，不写环境变量（环境变量只作为默认值与启动必需项）。

```sql
CREATE TABLE system_settings (
    key TEXT PRIMARY KEY,                  -- 见下表
    value JSONB NOT NULL,                  -- is_secret = TRUE 时为 AES-GCM 密文（base64），密钥复用 OTP_ENCRYPTION_KEY
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

| key | 类型 | 默认值来源 | 说明 |
|---|---|---|---|
| `embedding.base_url` | string | `EMBEDDING_BASE_URL` | OpenAI 兼容根地址，客户端拼 `/v1/embeddings` |
| `embedding.api_key` | secret | `EMBEDDING_API_KEY` | 只写不回显 |
| `embedding.model` | string | `EMBEDDING_MODEL` | |
| `embedding.dim` | int | `EMBEDDING_DIM` | **只读展示**（C8）；修改需走"重建向量索引"维护操作 |
| `embedding.timeout` | duration | `EMBEDDING_TIMEOUT` | 默认 2s |
| `rerank.base_url` / `api_key` / `model` / `timeout` | 同上 | `RERANK_*` | `/v1/rerank`，默认超时 3s |
| `ai.proxy` | string | `AI_PROXY` | `http(s)://` 或 `socks5(h)://`，留空直连；只作用于模型 API 请求 |
| `etl.sync_interval` | duration | `ETL_SYNC_INTERVAL` | 定时同步间隔，改后下一周期生效 |
| `etl.user_agent` | string | `ETL_USER_AGENT` | 抓取 UA |
| `etl.proxy` | string | `ETL_PROXY` | 只作用于漏洞源抓取 |
| `etl.avd_enabled` | bool | `ETL_AVD_ENABLED` | AVD 开关 |
| `etl.avd_crawl_interval` | duration | `ETL_AVD_CRAWL_INTERVAL` | |
| `auth.setup_token` | secret | `SETUP_TOKEN` | 初始化令牌（bootstrap token）；环境变量优先，未配置时由服务端生成并存这里 |

读取规则：

- 进程内缓存 + `updated_at` 校验（默认 30s TTL；`PUT /settings` 成功后主动失效），避免每次检索都查库。
- 环境变量提供默认值；系统设置覆盖运行时可调项。**启动必需项**（`DATABASE_URL`、`OTP_ENCRYPTION_KEY`、`BIND_ADDR`、`PUBLIC_ORIGIN`）仍只从环境变量读，不进设置页。
- secret 字段 `GET` 只返回 `{"configured": true, "hint": "sk-…abcd"}`；`PUT` 传空字符串表示清除，传 null 表示不改。
- 每次写入审计 `settings.update`，`detail` 记录 key 与旧/新值的**是否变更**（secret 不记录明文）。
- 代理实现：`http.Transport.Proxy`（Go 标准库支持 `http`/`https`/`socks5`/`socks5h` scheme），无新依赖；ETL 客户端与模型客户端各自构造 Transport，代理变更后重建客户端。

## 7. 认证与会话

**账号来源（D5）**

- 首次启动后，`POST /api/v1/setup` 仅在 `users` 表为空时可用，创建第一个 admin；之后该端点永久返回 409。**必须携带 bootstrap token（C4）**：`SETUP_TOKEN` 显式配置时优先用它；未配置时服务端在首次启动时随机生成一个令牌，**以 secret 形式存入 `system_settings`（键 `auth.setup_token`，AES-GCM 加密，密钥复用 `OTP_ENCRYPTION_KEY`）并打印到启动日志**，之后可用 `diting setup-token` 重新打印（`diting setup-token --generate` 可显式生成）。校验失败返回 403 并写审计。
- 之后只有 admin 能创建用户（`POST /api/v1/users`）、禁用/启用用户、改角色。禁用用户时撤销其全部会话与 MCP 令牌。
- **admin 破窗（C4）**：本机执行 `diting admin reset-password <username>`（需要数据库连接）重置密码，同时撤销该用户全部会话与未消费的 challenge，并写审计 `user.password_reset_cli`。admin 丢失密码 + OTP + 恢复码时，这是唯一恢复路径。
- **admin 在界面重置他人密码（D17 / C9）**：`POST /api/v1/users/{id}/reset-password` 生成一次性临时密码（**仅此一次返回**，服务端不存明文），置 `must_change_password = TRUE`，撤销该用户全部会话与未消费 challenge，写审计 `user.password_reset`。admin 不能直接指定新密码。

**登录流程**

1. `POST /api/v1/auth/login {username, password}`。限流（C6）：同一账号连续失败 5 次锁定 15 分钟（`failed_login_attempts` + `locked_until`），成功即清零；IP 维度单独计数，1 小时内失败 20 次才拒绝该 IP 15 分钟，避免共享 NAT 锁死整个团队。
2. 若用户 `otp_enabled` 或已有 Passkey → 返回 `challenge_id` 与 `available_factors: ["otp","passkey","recovery"]`，**此时尚未建立会话**；否则直接建立会话。
3. 二次因子验证：`POST /auth/login/otp`、`POST /auth/login/passkey/options` + `/auth/login/passkey/verify`、`POST /auth/login/recovery`。通过后建立会话，`auth_level` 记录实际使用的方式；challenge 一次性消费（`consumed_at`），有效期 5 分钟。
4. Passkey 无用户名登录（D7）：`POST /auth/login/passkey/options` 不带用户名，`allowCredentials` 为空；`/verify` 时用断言返回的 `credentialId` + `userHandle` 定位用户并校验。Passkey 自带用户验证，视为已满足第二因子，直接建立 `auth_level=passkey` 的会话。
5. 恢复码：8 组，一次性，SHA-256 哈希存储；用掉即标记 `used_at`。
6. `must_change_password = TRUE` 的会话只能调用 `POST /profile/password`、`GET /auth/me`、`POST /auth/logout`，其余接口返回 403 `password_change_required`；改密成功后清除该标志并撤销其他会话。

**会话**

- Cookie `diting_session`：32 字节随机 token，`HttpOnly`、`SameSite=Lax`、`Path=/`，`Secure` 由 `SESSION_COOKIE_SECURE` 决定（置于 TLS 反代后设为 true）；服务端只存 SHA-256。默认有效期 7 天，每次访问更新 `last_seen_at`。
- 登出、修改密码、禁用用户 → 撤销会话（`revoked_at`）。
- CSRF 防护：所有写方法要求 `Origin`（或 `Referer`）等于 `PUBLIC_ORIGIN`，且带自定义头 `X-DiTing-Request: 1`。

**个人中心**（PRD 2.3）

- 改显示名/邮箱：需当前密码。
- 改密码：需当前密码 + 二次因子（若已启用）。
- 启用 OTP：生成 secret（AES-GCM 加密存储）+ otpauth URI → 扫码 → 输入一次有效 TOTP，验证通过时在**同一事务**内置 `otp_enabled = TRUE` 且 `otp_confirmed_at = NOW()`，并同时生成 8 组恢复码（明文仅此一次展示）。
- 禁用 OTP：需密码 + 有效 TOTP。
- Passkey 注册/删除：注册需已登录会话；删除需密码 + 该 Passkey 的一次验证。`sign_count` 每次验证后更新，新值不大于旧值时记审计事件 `auth.passkey_clone_suspected`。
- 恢复码查看/重新生成：需密码 + 二次因子，明文仅展示一次。

**审计 action 取值**（写入 `audit_logs`）

`auth.login`（成功/失败）、`auth.logout`、`auth.otp_enable`、`auth.otp_disable`、`auth.passkey_register`、`auth.passkey_delete`、`auth.passkey_clone_suspected`、`auth.recovery_used`、`auth.recovery_regenerate`、`auth.password_change`、`auth.profile_update`、`user.create`、`user.update`、`user.password_reset`、`user.password_reset_cli`、`settings.update`、`settings.test`、`mcp.token_create`、`mcp.token_revoke`、`mcp.tool_call`、`etl.sync_start`、`etl.sync_end`、`etl.sync_failed`、`etl.record_withdrawn`、`etl.record_rekey`、`etl.record_merge`。

## 8. MCP 服务层

### 8.1 协议合规清单（M1 逐条实现并用 MCP Inspector 验证）

1. 单端点 `POST /mcp`；`GET`/`DELETE` 返回 405（`Allow: POST`）。
2. 请求体是单个 JSON-RPC 2.0 对象；`id` 必须是 string 或 int（`null` 拒绝 → HTTP 400 + `-32600`）；无 `id` 的通知返回 202 且无响应体。
3. 客户端必须发 `Accept: application/json, text/event-stream`；本服务始终返回 `Content-Type: application/json`。缺少 Accept 时仍按 JSON 处理（我的决定，避免误拒非严格客户端）。
4. `Mcp-Method` 头必须与 `body.method` 一致；缺失或不匹配 → HTTP 400 + `-32020 HeaderMismatch`。
5. `Mcp-Name`（`tools/call`）必须与 `params.name` 一致，支持 `=?base64?…?=` 哨兵解码；不一致 → 400 + HeaderMismatch。工具 schema 不声明 `x-mcp-header`，因此不实现 `Mcp-Param-*` 镜像头，收到时忽略（列为 M1 实测项）。
6. 每个 POST **必须**带 `MCP-Protocol-Version` 头：头缺失 → 400 + `-32020 HeaderMismatch`；头与 `_meta["io.modelcontextprotocol/protocolVersion"]` 不一致 → 同样 400 + `-32020`（报错码必须分清"头对不上"与"版本不支持"，否则客户端会误以为换个版本就能重试）。
7. 版本不在支持列表 → 400 + `-32022 UnsupportedProtocolVersionError`，`data.supported = ["2026-07-28"]`、`data.requested` 为请求版本。
8. 请求 `_meta` 的 `io.modelcontextprotocol/protocolVersion` 与 `io.modelcontextprotocol/clientCapabilities` 均为**必填**：缺 protocolVersion、缺 clientCapabilities、或 clientCapabilities 不是对象 → HTTP 400 + `-32602`（malformed request）。
9. 不依赖客户端未声明的能力（本服务不要求任何客户端能力，因此不会触发 `-32021`）。
10. Origin 头存在且不在白名单 → 403；不存在（非浏览器客户端）→ 放行。
11. 未知方法 → HTTP 404 + `-32601`；对 `initialize` 的错误消息中写明支持的协议版本（规范 SHOULD，便于 legacy 客户端给出可读诊断）。
12. 所有 result 含 `resultType: "complete"`；result `_meta` 含 `io.modelcontextprotocol/serverInfo`。
13. 无状态：不读不写 `Mcp-Session-Id`，忽略 `Last-Event-ID`，不依赖同一连接上的先前请求。
14. **必须**实现 `server/discover`：返回 `resultType`、`supportedVersions: ["2026-07-28"]`、`capabilities: {"tools": {}}`、`_meta["io.modelcontextprotocol/serverInfo"]`、`instructions`（给 LLM 的使用说明）、`ttlMs`、`cacheScope`。
15. 只使用规范定义的错误码：`-32700/-32600/-32601/-32602/-32603`、`-32020`、`-32021`、`-32022`；不使用 `-32002`、`-32042`，不使用 `-32000..-32019`。
16. 请求体上限 1 MiB（超出 → 413）；单请求处理超时 30s；Rerank 内部超时 3s。
17. 不实现 SSE、subscriptions、MRTR、resources、prompts、logging、分页游标。

### 8.2 工具契约

`tools/list` 结果：`{resultType: "complete", tools: [...], ttlMs: 0, cacheScope: "public"}`，按名称确定性排序；工具列表对所有连接一致（本服务不按令牌区分）。工具名只使用 `[A-Za-z0-9_.-]`。

> `ttlMs` 与 `cacheScope` 是 SEP-2549（可缓存结果）对 2026-07-28 客户端的**必填**字段：缺任一个，严格 schema 的客户端 SDK 会把整个 `tools/list` 结果判为非法，工具一个都注册不上（表现为客户端侧「服务未连接 / 0 个工具」）。`ttlMs: 0` 表示结果不缓存；`cacheScope: "public"` 表示该结果对同一服务端的所有连接共享。旧版 2025-11-25 兼容路径无此要求。

**`search_vulnerabilities`** — 按软件名与版本检索漏洞

```json
{
  "name": "search_vulnerabilities",
  "title": "检索漏洞",
  "description": "按软件名称（模糊）与可选版本检索漏洞，返回按 CVSS 降序的列表。不配置 AI 模型时返回纯工程匹配结果，并在 _meta 中标注增强状态。",
  "inputSchema": {
    "type": "object",
    "properties": {
      "software_name": {"type": "string", "description": "软件名称，支持别名与模糊匹配"},
      "version": {"type": "string", "description": "可选版本号；无法解析时结果标注 version_match=unknown"},
      "keyword": {"type": "string", "description": "可选关键字，匹配标题与描述"},
      "sort": {"type": "string", "enum": ["cvss_desc", "published_desc", "published_asc", "type"], "default": "cvss_desc"},
      "page": {"type": "integer", "minimum": 1, "default": 1},
      "page_size": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
      "enable_semantic": {"type": "boolean", "default": true},
      "enable_rerank": {"type": "boolean", "default": false},
      "include_withdrawn": {"type": "boolean", "default": false, "description": "是否包含已撤回 / 被拒绝的记录（C2）"}
    },
    "anyOf": [{"required": ["software_name"]}, {"required": ["keyword"]}],
    "additionalProperties": false
  },
  "outputSchema": {
    "type": "object",
    "properties": {
      "items": {"type": "array"},
      "total": {"type": "integer"},
      "page": {"type": "integer"},
      "page_size": {"type": "integer"},
      "enhancement_status": {"type": "string", "enum": ["none", "embedding", "embedding_rerank"]},
      "degraded": {"type": "boolean"},
      "degraded_reason": {"type": ["string", "null"]}
    },
    "required": ["items", "total", "page", "page_size", "enhancement_status", "degraded"],
    "additionalProperties": false
  }
}
```

每条 `items` 元素包含：`primary_id`、`title`、`severity`、`cvss_v3_score`、`published_at`、`status`、`version_match`（exact / range / unknown）、`source_ids`（命中的各来源编号）。

**`get_vulnerability`** — 按任一编号取漏洞详情

```json
{
  "name": "get_vulnerability",
  "title": "漏洞详情",
  "description": "按 CVE / CNNVD / CNVD / GHSA / AVD 任一编号获取漏洞详情，含各来源原始记录、受影响产品与参考链接。",
  "inputSchema": {
    "type": "object",
    "properties": {"id": {"type": "string", "description": "任一来源编号"}},
    "required": ["id"],
    "additionalProperties": false
  },
  "outputSchema": {
    "type": "object",
    "properties": {
      "primary_id": {"type": "string"},
      "title": {"type": ["string", "null"]},
      "description": {"type": ["string", "null"]},
      "severity": {"type": ["string", "null"]},
      "cvss_v3_score": {"type": ["number", "null"]},
      "published_at": {"type": ["string", "null"]},
      "is_domestic_only": {"type": "boolean"},
      "status": {"type": "string", "enum": ["active", "withdrawn", "rejected"]},
      "sources": {"type": "array"},
      "affected_products": {"type": "array"},
      "references": {"type": "array"}
    },
    "required": ["primary_id", "status", "sources", "affected_products"],
    "additionalProperties": false
  }
}
```

`tools/call` 结果：`{resultType: "complete", content: [TextContent(JSON 序列化结果)], structuredContent: <符合 outputSchema>, isError: false}`。业务错误（如编号不存在）用 `isError: true` + 说明文本返回，而不是 JSON-RPC error；协议级错误（参数不合法、未知工具）用 `-32602` / `-32601`。

### 8.3 降级信号与 `_meta` 命名

PRD 2.4 要求 Tool 响应 `_meta` 含 `enhancement_status` / `degraded` / `degraded_reason` / `transport`。规范对 `_meta` 键名有格式要求（推荐带厂商前缀，且第二段标签不得为 `modelcontextprotocol` 或 `mcp`），因此改为：

```json
"_meta": {
  "io.modelcontextprotocol/serverInfo": {"name": "diting", "version": "1.0.0"},
  "com.diting/enhancement-status": "embedding",
  "com.diting/degraded": false,
  "com.diting/degraded-reason": null,
  "com.diting/transport": "streamable_http/2026-07-28"
}
```

`degraded-reason` 取值：`embedding_not_configured`、`embedding_unavailable`、`embedding_timeout`、`embedding_rebuilding`（向量索引重建或首次全量回填未完成，D19 / C8）、`rerank_not_configured`、`rerank_timeout`、`rerank_error`。REST 响应体使用 snake_case 字段名（与前端约定），MCP `_meta` 使用规范键名。

### 8.4 认证与审计

- 每个 `POST /mcp` 必须带 `Authorization: Bearer <token>`；令牌不得出现在 URL。
- 缺失/无效/已吊销/已过期 → HTTP 401 + `WWW-Authenticate: Bearer realm="diting", error="invalid_token"`，**不带** `resource_metadata`。
- 校验方式：SHA-256(token) 查 `mcp_tokens`，`revoked_at IS NULL` 且（`expires_at IS NULL OR expires_at > NOW()`）；成功后更新 `last_used_at`。
- 令牌不绑定用户权限（v1.0 所有令牌权限相同），但 `created_by` 与令牌名会写入审计。
- 每次 `tools/call` 写 `audit_logs`：`action='mcp.tool_call'`、`mcp_token_id`、`detail = {tool, params_summary, duration_ms, result_count, degraded}`。`server/discover` 与 `tools/list` 不写审计（避免噪音；我的决定）。

### 8.5 旧版兼容层（2025-11-25 及更早）

**动因**：2026-07-28 把协议改成无状态单端点（`initialize` → `server/discover`，取消协议级会话，
`Mcp-Method`/`Mcp-Name`/`MCP-Protocol-Version` 头必填）。但官方 SDK 与其驱动的客户端
（MCP Inspector 2.17、Claude Desktop 等）目前仍只实现到 2025-11-25，只会发 `initialize`
且不带任何 `Mcp-*` 头。若严格回绝，M1-19「MCP Inspector 实测」无法验收，且用户拿去接真实
客户端会全部连不上。因此 `/mcp` 在保留 2026-07-28 严格实现的同时，增加一条旧版兼容通道。

**分流口径**（在认证与 Origin 校验之后判定，实现见 `internal/mcp/legacy.go`）：

| 请求特征 | 走向 |
|---|---|
| body `_meta.io.modelcontextprotocol/protocolVersion` == `2026-07-28` | 2026-07-28 严格路径（漏带头/头不一致照旧报 `-32020`，**不会**被静默降级） |
| 无 body 版本，`MCP-Protocol-Version` 头是已知旧版本（`2025-11-25` 等） | 旧版兼容层 —— 官方 SDK 在 `initialize` 之后会给每个请求补该头，若不这样判，其后的 `tools/list` 会因缺 `Mcp-Method` 被误判 `-32020` |
| 完全没有版本信息（无头、`_meta` 无版本） | 旧版兼容层（旧客户端从不带这些头） |
| 版本头是未知版本 | 2026-07-28 严格路径，返回 `-32022` |

**兼容层行为**：

- `initialize`：按客户端请求版本协商（支持 `2025-11-25`/`2025-06-18`/`2025-03-26`/`2024-11-05`，
  不支持的版本回退到 `2025-11-25`），返回 `protocolVersion`、`capabilities.tools`、
  `serverInfo`、`instructions`，并在响应头签发 `Mcp-Session-Id`（进程内会话，TTL 1 小时，
  过期或伪造的会话头返回 404，客户端重新握手即可）。
- `notifications/initialized`、`notifications/cancelled` → 202 无响应体。
- `ping` → `{}`；`tools/list` → 工具清单（旧版信封，**不带** `resultType`）。
- `tools/call` → 与严格路径共用执行逻辑，返回 `content[{type:"text"}]` +
  `structuredContent` + `isError`；工具级失败（如查不到漏洞）用 `isError=true` 而不是协议错误。
- 未知方法 → `-32601`；未知工具/参数不合法 → `-32602`；HTTP 状态统一 200（旧版口径）。
- 审计口径不变：`tools/call` 照旧写 `mcp.tool_call`。
- 兼容层**不**实现旧版的 SSE（GET）流与 `resources`/`prompts`：`GET /mcp` 仍返回 405，
  未实现能力不在 `capabilities` 里声明，客户端不会去调。

## 9. REST API（前端与运维使用）

统一前缀 `/api/v1`，JSON 请求/响应，错误体 `{"error": {"code": "...", "message": "..."}}`。鉴权 = session cookie；写操作要求 CSRF 头。

| 域 | 方法与路径 | 说明 |
|---|---|---|
| 启动 | `POST /setup` | 仅 `users` 为空时可用，需 bootstrap token，创建首个 admin |
| 认证 | `POST /auth/login`、`/auth/login/otp`、`/auth/login/passkey/options`、`/auth/login/passkey/verify`、`/auth/login/recovery`、`POST /auth/logout`、`GET /auth/me` | 见 7 |
| 个人中心 | `PATCH /profile`、`POST /profile/password`、`POST /profile/otp/setup`、`/profile/otp/confirm`、`/profile/otp/disable`、`GET/POST /profile/passkeys`、`POST /profile/passkeys/options`、`/profile/passkeys/verify`、`DELETE /profile/passkeys/{id}`、`POST /profile/recovery-codes` | 见 7 |
| 用户（admin） | `GET /users`、`POST /users`、`PATCH /users/{id}`、`POST /users/{id}/reset-password` | 创建/禁用/改角色；重置密码返回一次性临时密码并强制改密（D17） |
| 系统设置（admin） | `GET /settings`、`PUT /settings`、`POST /settings/test` | 见 6.8；`/settings/test` 做连通性测试（embedding / rerank / 两个代理）；secret 只写不回显 |
| MCP 令牌（admin） | `GET /mcp-tokens`、`POST /mcp-tokens`、`DELETE /mcp-tokens/{id}` | 明文仅创建时返回一次 |
| 检索 | `POST /vulnerabilities/search`、`GET /vulnerabilities/{id}` | 与 MCP 工具共用 service |
| 导出 | `POST /export`、`GET/POST /export/templates`、`DELETE /export/templates/{id}` | 同步流式 CSV/Excel，单次 ≤50,000 行（C5）；字段映射模板存库（M3） |
| 运维 | `GET /etl/sources`、`POST /etl/sources/{name}/sync`、`GET /etl/backfill`、`GET /healthz` | 同步状态与手动触发；`/etl/backfill` 返回向量回填进度（pending / done / failed，D19） |
| 审计（admin） | `GET /audit-logs` | 只读查询（D15）：按用户 / 动作 / 时间 / MCP 令牌过滤，分页 |

`POST /vulnerabilities/search` 请求体与 `search_vulnerabilities` 工具入参一致，响应体为 `{items, total, page, page_size, enhancement_status, degraded, degraded_reason}`。

## 10. ETL

**SourceAdapter 接口**

```go
type AdapterKind string // "api" | "html"

type SourceAdapter interface {
    Name() string
    Kind() AdapterKind
    Enabled(cfg *config.Config) bool
    Fetch(ctx context.Context, cursor Cursor) (Batch, error) // Batch{Records []RawRecord, Next Cursor}
}

type RawRecord struct {
    SourceID string
    Raw      []byte            // 原始 JSON/XML
    Normalized *domain.Vulnerability // 归一化结果（受影响产品、版本区间等）
}
```

**管线**：`Fetch` → 归一化 → 合并写入（单事务 upsert 主表 + 明细 + 受影响产品 + 入向量队列）→ 更新 `sync_state`/`sync_runs`。任一适配器错误：记 `sync_runs.status='failed'` 与 `last_error`，跳过该源，**不阻塞**其他源。落库成功率定义：单次同步窗口内 `upserted / fetched ≥ 99%`（按源统计）。

**源与增量（M1 需实测并固定机制）**

| 源 | 方式 | 增量游标 | 备注 |
|---|---|---|---|
| cvelistV5 | GitHub 仓库 JSON | `cves/deltaLog.json` 增量清单 + `dateUpdated` 水位线 | **M1 实测**：上游无 `deltaLog.json` / `deltaLog_prev.json`（均 404），增量清单是**固定路径** `cves/deltaLog.json`，顶层为 JSON 数组，展平各批次的 new + updated；按 `dateUpdated >= 水位线` 筛选；清单的 ETag / Last-Modified 用于条件请求。全量归档走 `diting import cvelistv5` 手工导入通道 |
| NVD API 2.0 | REST | `lastModStartDate`/`lastModEndDate` + 分页 | API Key 可配（`ETL_NVD_API_KEY`），无 Key 速率受限 |
| OSV | GCS 批量包 | 各 ecosystem `all.zip` + ETag 条件请求 | **2026-12-05 实测**：官方桶不提供增量包（`modified.zip`/`modified.json`/`all.json` 均 404，`api.osv.dev` 无 `/v1/vulns/modified`），故增量为「全量快照包 + ETag/304 短路」，包未变更则整个生态跳过；生态范围由 `ETL_OSV_ECOSYSTEMS` 控制，默认 npm、pypi、go、maven、debian、alpine；**全量历史**（D11） |
| CNNVD | XML | 管理员手工导入（`diting import cnnvd <file\|dir>`） | **2026-12-04 实测**：站点为 SPA，接口在 `/cnnvdweb/*` 且需前端签名（`/cnnvdweb/tourist/sign` + `X-Appid`/`X-Timestamp`），未签名返回 `5111 缺少必要的签名校验参数！`；官方 XML 包下载入口同属签名+权限体系 → 不做逆向自动抓取，改为手工导入通道；CNVD 备选实测 HTTP 521，暂不采用 |
| AVD（P2/M3） | colly 网页抓取 | 列表页翻页 + 去重 | 默认关闭；失败静默跳过；仅列表页核心字段 |

**CNNVD 手工导入的口径（2026-12-04 裁定）**：
- **源内唯一键只能是条目自身的 CNNVD 编号**。缺自身编号的条目（哪怕带关联 CVE）一律跳过并计入失败数——用关联 CVE 顶替 `source_id` 会让两条不同 CNNVD 编号、同一 CVE 的记录撞 `(source, source_id)` 唯一键而相互覆盖。
- **关联 CVE 只认显式 CVE 字段**（`cveid` / `cve-id` / `cveId` / `CVE_ID` / `cve` 等）。编号字段里的 CVE 形态取值与参考链接里的 CVE 都**不**算关联，链接只进 `ref_urls`。
- **解析必须流式**：识别到记录元素时只解码这一棵子树，解完立即转成记录并释放；整包元素树不得同时驻留内存（年度包可达数百 MB）。
- **失败必须留痕**：整包解析失败同样在 `sync_runs` 建一条 `status='failed'` 记录并写原因（不得让运行记录缺失或停在 `running`）；单条入库失败计入 `failed` 不中断整批；目录导入时单个包失败不中断其余包，最后汇总并以非 0 退出码结束。
- **开关独立**：手工导入受 `ETL_IMPORT_ENABLED` 控制，与定时抓取开关解耦（关掉自动同步不影响管理员的一次性导入）。

**调度**：进程内 ticker（`ETL_SYNC_INTERVAL`，默认 24h），启动时错峰 + 抖动；用 PostgreSQL advisory lock 保证同一源同一时刻只有一个同步在跑；手动触发与定时共用同一入口。

**调度实现（`internal/etl/sched.go`，2026-12-04）**：`Scheduler.Run` 每轮先等 `interval`+抖动再执行，**启动时不立即同步**（首次全量约 35 万条，避免实例刚起来就打满上游与数据库 IO）；间隔每轮从 `etl.sync_interval` 重新读取，因此改设置无需重启。适配器由 `AdapterFactory` **每轮重建**，`etl.user_agent` / `etl.proxy` 的改动在下一个周期生效。锁键是 `pg_try_advisory_lock(hashtext('diting:etl:'||source))`，前缀避免与迁移执行器的锁撞键；锁是会话级的，因此固定在同一条连接上取用，解锁失败时直接销毁该连接（绝不带锁回连接池）。单个来源失败或拿不到锁都不影响其余来源，`cnnvd` 出现在 `ETL_SOURCES` 里只表示"认可的来源"，不进调度队列。

**出网与存储（D10 / D12）**：部署环境可直连上述源，v1.0 不提供离线导入通道。抓取需遵守各源速率限制，NVD 建议配置 API Key。所有来源的原始记录都保留在 `vulnerability_sources.raw`（JSONB，由 PostgreSQL 自动压缩），首次全量加索引的磁盘预算为 5–15 GB，部署文档需给出实测值与扩容提示。规模基线：4C8G、十几人并发。

**运行时可调（D16 / D18 / D20）**：同步间隔、User-Agent、AVD 开关与间隔、抓取代理都从系统设置读取（6.8），修改后**无需重启**，下一个调度周期生效；手动触发使用当前设置。`etl.proxy` 只作用于抓取请求，模型 API 使用 `ai.proxy`；两者独立，留空即直连。

## 11. 检索与降级

**结构化检索（默认，纯工程）**

1. `software_name` 归一化后查 `product_aliases`（精确 + pg_trgm 相似度阈值），得到候选 `(vendor, product)`；未命中则直接对 `affected_products.product` 做 trigram 相似度匹配（阈值 0.3）。
2. 在 `affected_products` 上按候选产品过滤，再按 6.5 做版本区间过滤。
3. 排序：默认 `cvss_v3_score DESC NULLS LAST, published_at DESC`；可选 `published_desc`、`published_asc`、`vuln_type`。分页 `page`/`page_size`（默认 20，最大 100）。
4. 返回每条记录的 `version_match`（exact / range / unknown）与命中的源编号列表。
5. 默认只返回 `status = 'active'` 的记录；`include_withdrawn=true` 时一并返回 withdrawn / rejected 并在结果里标注状态（C2）。

**结构化检索的实现口径（2026-12-05 性能改造后，与上面的步骤一一对应）**

1. 候选产品：别名表命中（`alias_norm` 精确 + pg_trgm 的 `%` 运算符，阈值 0.3，通过 `SET LOCAL pg_trgm.similarity_threshold` 与代码阈值对齐）；别名表没命中时退回 `affected_products.product`（精确与 trigram 分两条查询，让 planner 分别用上 `idx_affected_product` 与 `idx_affected_product_trgm`）。
2. 版本判定：**仍然只走 `version.Match`**（不另写一套字符串比较），但判定对象从"几十万行受影响产品"缩小到"去重后的版本元组"——受影响的版本信息分两种形态：精确版本行（`version_exact` 归一后非空，Match 只比精确版本）与区间版本行（`version_exact` 为空，走 `range_kind` + 起止 + `last_affected`）。判定通过的元组按同一个元组键带回 SQL 完成漏洞集合筛选。
3. 排序与分页：默认 `cvss_v3_score DESC NULLS LAST, published_at DESC NULLS LAST, primary_id ASC`。
4. **两段式取数**：产品维度且无关键字时，主查询只取排序需要的窄列（`id / primary_id / cvss_v3_score / published_at / status`），再按主键把当前页几十行的宽列（标题/等级/描述）回表补齐——避免为 20 条结果回表几万行漏洞记录。命中集合用 `v.id = ANY(ARRAY(...))` 而不是 JOIN，让 planner 走索引扫描而非 Hash Join + 全表扫。
5. 漏洞 ID 过滤一律用 uuid 比较（`v.id = ANY($1::uuid[])`），不用 `v.id::text = ANY($1::text[])`——后者在 2.3 万个 ID 时要 65 秒。
6. 配套的两个覆盖索引（迁移 `0006_search_covering_indexes`）：`idx_affected_product_vuln (product, vendor, vulnerability_id)` 让"候选产品 → 漏洞集合"这一步走 Index Only Scan；`idx_vuln_cover (id) INCLUDE (cvss_v3_score, published_at, primary_id, status)` 让"命中集合 → 排序取前 N"走 Index Only Scan。两者缺一不可。

**实测（2026-12-05，真实库：vulnerabilities 65.7 万行 / affected_products 118 万行，40 个高频产品样本）**：改造前 P50=6.79s P95=7.58s；改造后（加覆盖索引）**P50=37ms P95=263ms**，满足 G2 的 P95 ≤500ms。基准用例见 `internal/search/live_latency_test.go`（`-tags live`）。

**语义检索（可选）**

- 查询文本 = `software_name + version`（或 keyword）→ Embedding REST → pgvector 余弦 top-K（K=50）→ 与结构化结果做加权融合（结构化命中优先，向量结果补充召回）→ 排序。
- 未配置 Embedding、调用失败或超时 → 回退纯工程结果，`degraded=true`，`degraded_reason` 分别为 `embedding_not_configured` / `embedding_unavailable` / `embedding_timeout`。
- 向量未就绪的记录不参与语义检索（PRD 2.1），不阻塞主流程。
- 向量索引重建或首次全量回填未完成时，语义检索整体不可用 → `degraded=true`、`degraded_reason=embedding_rebuilding`，结构化检索不受影响；回填进度由 `GET /etl/backfill` 与 admin 运维页展示（D19）。

**Rerank（可选）**

- 仅当请求显式开启且配置了 Rerank 服务时启用；对 top-K 做 Cross-Encoder 重排；3s 超时或出错 → 保留原排序，`degraded=true`，`degraded_reason` 为 `rerank_timeout` / `rerank_error`；未配置 → `rerank_not_configured`。

**enhancement_status**：`none`（未生效任何增强）、`embedding`、`embedding_rerank`（两者都生效）。

## 12. 前端

- `web/`：Next.js App Router，`output: 'export'`（纯静态，无 middleware / server actions / 动态路由参数），shadcn/ui Base UI preset（`npx shadcn@latest init -b base`），CI 执行 `pnpm ls @radix-ui/*` 检查。
- 构建产物由 Go `embed.FS` 托管；开发期 Next.js 跑 3000，`/api` 与 `/mcp` 代理到 9191。
- 页面：`/login`（密码 + OTP / Passkey / 恢复码入口）、`/profile`（OTP 二维码、Passkey 管理、恢复码）、`/search`（查询面板、增强开关、结果表格、增强状态指示）、`/admin/users`（含重置他人密码）、`/admin/tokens`、`/admin/etl`（同步状态、手动触发、向量回填进度）、`/admin/settings`（Embedding/Rerank 地址·令牌·模型·超时、抓取频率与 User-Agent、两个代理、连通性测试）、`/admin/audit`（审计只读查询）。
- WebAuthn 直接用浏览器原生 `navigator.credentials`（`create`/`get` + base64url 编解码），不引入第三方认证 UI 库；OTP 输入使用 shadcn Base 版 Input OTP 组件（PRD"自行封装"可省）。
- 增强状态指示：结果页显示 `enhancement_status` 与降级原因；`version_match=unknown` 时提示"版本未能校验"。

## 13. 配置

```bash
# 服务
BIND_ADDR=127.0.0.1:9191
PUBLIC_ORIGIN=http://localhost:9191        # CSRF/Origin 校验、WebAuthn origin；必须是用户访问的固定域名（D13）
SESSION_COOKIE_SECURE=false                # 置于 TLS 反代后设为 true
SESSION_TTL=168h
LOG_LEVEL=info

# WebAuthn（必须与浏览器地址栏的固定域名一致；RP ID 不能是 IP，用 IP 访问时 Passkey 不可用）
WEBAUTHN_RP_ID=localhost
WEBAUTHN_RP_ORIGIN=http://localhost:9191
WEBAUTHN_RP_NAME=谛听

# 数据库
DATABASE_URL=postgres://diting:***@127.0.0.1:5436/diting   # 项目自有实例；口令写在仓库本地 .env 中

# 认证
OTP_ENCRYPTION_KEY=<32字节 hex>            # AES-GCM
SETUP_TOKEN=                               # 留空则首次启动随机生成并打印到启动日志（C4）

# MCP
MCP_ALLOWED_ORIGINS=http://localhost:9191  # 默认等于 PUBLIC_ORIGIN

# AI 增强（可选；留空即纯工程模式；以下均为默认值，可在系统设置页覆盖，见 6.8）
EMBEDDING_BASE_URL=
EMBEDDING_API_KEY=
EMBEDDING_MODEL=
EMBEDDING_DIM=1024                        # M2 迁移按此建列；改动需走"重建向量索引"维护操作并全量重算（C8）
EMBEDDING_TIMEOUT=2s
RERANK_BASE_URL=
RERANK_API_KEY=
RERANK_MODEL=
RERANK_TIMEOUT=3s
AI_PROXY=                                 # http(s):// 或 socks5(h)://，留空直连；只作用于模型 API 请求

# 向量自动回填（服务启动后消费队列里已有的待办；只从环境变量读，不进系统设置页）
EMBEDDING_AUTO_BACKFILL=true             # false 关闭自动消费；关闭后仍可用 `diting embedding backfill` 手工回填
EMBEDDING_BACKFILL_WORKERS=4             # 并发消费数
EMBEDDING_BACKFILL_BATCH=32              # 单个消费者每轮取的任务条数
EMBEDDING_BACKFILL_MAX_ATTEMPTS=3        # 单条任务的重试上限，超过记 failed
EMBEDDING_BACKFILL_BACKOFF=10s           # 失败重试的退避时长
EMBEDDING_BACKFILL_IDLE_INTERVAL=5s      # 队列无进展时的轮询间隔

# ETL
ETL_SOURCES=cvelistv5,nvd,osv,cnnvd
ETL_OSV_ECOSYSTEMS=npm,pypi,go,maven,debian,alpine   # D11
ETL_SYNC_INTERVAL=24h                     # 可在系统设置页调整（D18）
ETL_NVD_API_KEY=
ETL_HTTP_TIMEOUT=60s
ETL_USER_AGENT=diting/1.0 (+local)       # 可在系统设置页调整（D18）
ETL_PROXY=                                # http(s):// 或 socks5(h)://，留空直连；只作用于漏洞源抓取
ETL_AVD_ENABLED=false
ETL_AVD_CRAWL_INTERVAL=24h
```

与 PRD 第 6 节的差异：`MCP_BIND_ADDR` → `BIND_ADDR`；**移除** `AUTH_JWT_SECRET`（不再签发 JWT）与 `AUTH_SESSION_SECRET`（会话用随机 token + DB 哈希，无需签名密钥）；`WEBAUTHN_RP_ORIGIN` 与 `MCP_ALLOWED_ORIGINS` 改为 9191；新增 `PUBLIC_ORIGIN`、`SESSION_*`、`SETUP_TOKEN`、`EMBEDDING_*`、`RERANK_*`、`ETL_*`（除 AVD 外）。`EMBEDDING_DIM` 的语义从"建表维度"改为"M2 建列依据"（D14）。`EMBEDDING_API_KEY` / `RERANK_API_KEY` / `AI_PROXY` / `ETL_PROXY` 为新增默认值；这些以及 Embedding/Rerank 的地址、模型、超时、ETL 的同步间隔与 User-Agent、AVD 开关与间隔，都可在系统设置页覆盖（6.8，D16 / D18 / D20）；`DATABASE_URL`、`OTP_ENCRYPTION_KEY`、`BIND_ADDR`、`PUBLIC_ORIGIN` 只从环境变量读。`EMBEDDING_AUTO_BACKFILL` 与 `EMBEDDING_BACKFILL_*`（服务启动后的向量回填消费者开关与调参）同样只从环境变量读。

## 14. 里程碑与任务拆解

任务编号用于后续实施计划；每个阶段末尾列出验收。

### M0 工程底座（PRD 未列，建议补入）

- M0-01 `git init`、`.gitignore`、目录骨架、`Makefile`（build/test/lint/migrate）
- M0-02 示例 `.env`（连接项目自有实例 `127.0.0.1:5436/diting`）；**不再有 docker compose**
- M0-03 配置加载与启动校验（必填项、密钥长度、`PUBLIC_ORIGIN` 与 WebAuthn 一致性）
- M0-04 迁移执行器（顺序 SQL、事务、`schema_migrations`）
- M0-05 CI：Go lint + test、前端 lint + build、Radix 依赖检查
- M0-06 前端构建产物嵌入与本地开发代理脚本

### M1 数据底座 + 认证基础 + MCP 原型

- M1-01 漏洞侧迁移（6.2、6.3；**不含**向量列，见 6.6）
- M1-02 `SourceAdapter` 接口 + 管线骨架 + `sync_state`/`sync_runs`
- M1-03 cvelistV5 适配器（含增量机制 spike）
- M1-04 NVD API 适配器（分页、速率限制、API Key）
- M1-05 OSV 适配器（`ETL_OSV_ECOSYSTEMS` 六个主流生态，全量历史）
- M1-06 CNNVD 前置条件调研（**PRD 要求的 M1 任务**，**结论已出**：站点需前端签名，不做逆向；降级为管理员手工导入官方 XML 包，CLI `diting import cnnvd <file\|dir>`），产出写入 `docs/etl/cnnvd.md` 与部署文档
- M1-07 归一化与合并规则实现（6.4）+ 幂等 upsert + 生命周期（撤回 / 重键 / 合并）
- M1-08 别名映射构建（C3）：从已入库数据派生（NVD CPE 的 vendor/product、国内源的产品名）+ 仓库内人工种子（含中文软件名）
- M1-09 纯工程检索（别名 + trgm + 版本区间）+ 排序分页 + `version_match` + `include_withdrawn`
- M1-10 检索基准测试（P95 ≤500ms；基线：4C8G、十几并发、全量历史数据，D12）
- M1-11 认证迁移（6.1，含 `must_change_password`）+ `POST /setup`（bootstrap token）+ admin 创建用户 + `diting admin reset-password`（C4）
- M1-12 密码登录（Argon2id）、限流、会话 cookie、登出、`/auth/me`
- M1-13 审计写入封装
- M1-14 MCP JSON-RPC 核心（`HandleJSONRPC`、结果/错误构造、`_meta` 校验）
- M1-15 MCP HTTP 传输层（8.1 全部条目：头校验、Origin、400/403/404/405/202、413、超时）
- M1-16 `server/discover` 实现
- M1-17 `tools/list`（两个工具的 schema）+ `tools/call` 骨架（暂用纯工程检索结果）
- M1-18 MCP Bearer Token 校验中间件 + 审计（令牌表在 M1 即建好）
- M1-19 MCP Inspector 实测（**结论已出**：官方 SDK 停留 2025-11-25，Inspector 2.17 用 `initialize` 握手；因此 `/mcp` 增加 8.5 的旧版兼容层，Inspector 可直接 `initialize`→`tools/list`→`tools/call` 通过；2026-07-28 严格路径用报文级断言覆盖）
- M1-20 前端脚手架（Next.js + shadcn base + 静态导出）+ 登录页骨架 + Radix 检查
- M1-21 系统设置表与读写 service（6.8：缓存与失效、secret AES-GCM 加密、审计 `settings.update`）+ 代理感知的 HTTP 客户端工厂（`http.Transport.Proxy`）

**M1 验收**：ETL 能把**三源**（cvelistV5 / NVD / OSV）数据落库，且 **CNNVD 手工导入通道可用**（`diting import cnnvd` 落库成功且幂等）；纯工程检索 P95 ≤500ms；能登录并建立会话；MCP Inspector 能连上并通过 `tools/list`、`tools/call`（经 8.5 兼容层用 `initialize` 握手；2026-07-28 的 `server/discover`、头校验与令牌认证由报文级测试覆盖）；CNNVD 前置条件结论已写入文档。

### M1.5 多因子认证完整实现

- M1.5-01 TOTP setup/confirm/disable + 恢复码生成/使用/重新生成
- M1.5-02 Passkey spike：go-passkeys 验证流程 + challenge 签发/存储 + options JSON 拼装 + `userHandle` 映射
- M1.5-03 Passkey 注册/验证/删除 + `sign_count` 更新与克隆检测
- M1.5-04 Passkey 无用户名登录（discoverable）+ 作为第二因子
- M1.5-05 二次因子登录流程（challenge 表、可用因子列表、一次性消费）
- M1.5-06 个人中心 API 全量（7）
- M1.5-07 登录页与个人中心前端页面（OTP 二维码、Passkey 按钮、恢复码）
- M1.5-08 MCP 令牌管理界面（创建/吊销，明文一次）+ 用户管理界面（含重置他人密码，临时密码一次显示 + 强制改密）
- M1.5-09 浏览器兼容性实测（Windows Hello、macOS/iOS、Android、密码管理器）
- M1.5-10 系统设置界面 `/admin/settings`（Embedding/Rerank 地址·令牌·模型·超时、抓取频率与 UA、两个代理）+ 连通性测试 `POST /settings/test`（写审计 `settings.test`）

**M1.5 验收**：PRD 第 9 节"认证体系"清单全部勾选；无用户名 Passkey 登录可用；恢复码可兜底。

### M2 向量增强 + MCP 工具集成

- M2-01 pgvector 迁移（6.6，按 `EMBEDDING_DIM` 建列与 HNSW 索引）+ Embedding 客户端（OpenAI 兼容 `POST /v1/embeddings`，超时、维度校验；从系统设置读取地址/令牌/模型/超时/`ai.proxy`）
- M2-02 异步向量队列（`embedding_jobs`、worker 池、SKIP LOCKED、重试）+ 首次全量回填（`diting embedding backfill` + `GET /etl/backfill` 进度）+ 吞吐目标 ≥20 条/秒（worker 数可调）
- M2-03 语义检索 + 与结构化结果的融合
- M2-04 回退机制与降级标记（未配置/不可用/超时/回填未完成 `embedding_rebuilding`）
- M2-05 MCP 工具完整实现（`search_vulnerabilities`、`get_vulnerability`、structuredContent、审计、`_meta`）
- M2-06 REST 检索接口（与工具共用 service）
- M2-07 HNSW 增量写入压测（必要时调参或评估 IVFFlat）
- M2-08 前端查询面板（增强开关、增强状态指示）
- M2-09 换维度与重建向量索引维护操作（drop 索引 → alter 类型 → 清空 `embedded_at` → 全量重排；期间 `degraded_reason=embedding_rebuilding`，C8）

**M2 验收**：配置 Embedding 后语义检索 P95 ≤800ms；断开 Embedding 服务后检索自动回退且 `degraded=true`；工具调用审计可查到令牌与耗时；**首次全量回填完成（`embedding_jobs` pending = 0）且吞吐达标（≥20 条/秒）**——未完成不得进入 M3（D19）。

### M3 重排序 + 可选源 + 交付

- M3-01 Rerank 集成（显式开启、3s 超时降级）
- M3-02 AVD `HTMLSourceAdapter`（colly、默认关闭、失败静默跳过）
- M3-03 合规导出（同步流式 CSV/Excel、单次 ≤50,000 行、字段映射模板存库 + 管理界面、编号可追溯）—— **已于 v0.8.0 下线**：导出接口、导出界面与 `export_templates` 表一并移除，本条不再是待实现项
- M3-04 运维界面（同步状态、手动触发）+ 审计日志只读查询界面（D15）
- M3-05 部署文档（固定域名与 WebAuthn 要求、bootstrap token 与 CLI 破窗、OTP 恢复流程、磁盘预算与审计表容量估算、CNNVD 认证说明、AVD 启用与非稳定性提示、**静态 Bearer Token 的配置方式与 OAuth 说明**）
- M3-06 发布 v1.0（版本号、README、许可）；发布前检查：向量回填 pending = 0、无未处理 failed 任务（D19）

**M3 验收**：PRD 第 9 节全部清单勾选；Rerank 3s 超时降级可复现；AVD 关闭时主流程不受影响。

## 15. 风险与确认状态

### 15.1 规范偏离（需知悉）

- **R1 静态 Bearer Token 不是 OAuth 2.1**。MCP 授权规范对 HTTP 传输是 SHOULD 遵循 OAuth 2.1 + RFC9728 元数据发现；本设计按 D6 采用静态令牌，属规范允许的"自定义认证策略"。后果：支持自动发现的客户端在 401 后可能尝试发现授权服务器并失败，必须手工配置 `Authorization` 头。缓解：401 不带 `resource_metadata`；部署文档写明；若后续需要，可增量实现 RFC9728 元数据端点而不改令牌模型。
- **R2 PRD 的 `_meta` 降级键名不合规**。裸键名改为 `com.diting/*` 前缀（8.3）。PRD 2.4 与第 9 节相应条目需同步修订。

### 15.2 实现风险

- **R3 go-passkeys 只做验证**：challenge 生成与存储、`PublicKeyCredentialCreationOptions/RequestOptions` 的 JSON 拼装、`userHandle` 映射都要自己实现。M1.5-02 先做 spike。
- **R4 Next.js 静态导出的限制**：不能用 middleware、server actions、动态路由参数；需确认当前 Next.js 版本对 App Router + `output: 'export'` 的行为。
- **R5 数据源增量机制与体量（2026-12-05 实测，已消解）**：OSV 侧实测**不存在增量包** —— `modified.zip` / `modified.json` / `all.json` 全部 404，`api.osv.dev` 的 `/v1/vulns/modified` 也不支持；唯一可行的增量机制是「全量快照包 + ETag/304 短路」（桶里另有逐条 JSON 与 GCS 列表 API 可做真增量，属后续可选项）。首次全量实测（OSV 六生态，`docs/etl/osv.md`）：抓取/入库 **369626/369626，失败 0**，耗时 **94 分 27 秒**（≈65 条/秒），`affected_products` 595578 行，三表合计 **2103 MB**、整库 2301 MB —— **在 D12 的 5–15 GB 预算内**，无需缩减生态或历史范围。第二轮同步 2.26 秒、0 条（全部 304 短路），增量链路成立。
- **R6 CNNVD 数据获取门槛（已消解为已知约束）**：站点接口需前端签名且 XML 包下载需权限，**不做逆向**；改为管理员手工获取官方 XML 包 + CLI 导入。风险转为"管理员拿不到包"——此时国内源数据缺失，但不影响三源主链路。
- **R7 客户端兼容性**：Claude Desktop 当前版本若仅支持 legacy `initialize`，则 M1 验收中该项记为已知限制，并触发 legacy 兼容层立项评估（D3）。
- **R8 HNSW 增量写入**：每日同步的写入延迟需 M2 压测，必要时调 `ef_construction`/`m` 或评估 IVFFlat。
- **R9 中文关键字检索**：pg_trgm 对中文可用但索引较大；v1.0 不引入 zhparser，必要时再评估。关键字路径的 `similarity(...) >` 谓词无法命中 GIN 表达式索引（实测 25 秒），当前保留计划约定的语义未改，达标依赖后续换策略（见 R15）。
- **R15 检索延迟依赖索引形态（2026-12-05 实测，已消解）**：结构化检索的 P95 从 7.58 秒降到 263 毫秒靠的是三件事——trigram 谓词从 `similarity() >` 换成 `%`（前者不走 GIN）、漏洞 ID 过滤从 uuid 转文本比较换成 uuid 比较、以及两个覆盖索引（`idx_affected_product_vuln` 与 `idx_vuln_cover`）。**两个覆盖索引缺一不可**（实测：只有前者 P95=468ms，只有后者 P95=750ms，缺两个 P95=833ms）。后果：这两条是硬依赖，后续若调整表结构必须同步这两个索引，否则检索延迟会立刻退化回秒级；迁移 `0006_search_covering_indexes` 因此不能删。关键字（keyword-only）路径不在 PRD 的 500ms 验收线上（PRD 第 295 行只要求 `software_name + version`），其 `similarity() >` 谓词仍是慢路径，后续要改用可命中索引的写法或拆分检索策略。
- **R10 Passkey 平台差异**：无用户名登录在不同浏览器/平台行为不一致，M1.5-09 实测。
- **R11 单端口与前端打包**：前端产物随二进制发布，CI 需串好"前端构建 → Go 嵌入 → 二进制"流水线。
- **R12 外部模型 API 与代理扩大出网面**（D16 / D20）：设置页允许把 Embedding/Rerank 指向外网并配代理，意味着查询文本会离开内网。缓解：令牌 AES-GCM 加密存储、只写不回显、审计只记是否变更、部署文档提示"内网敏感场景请把模型服务指向本地并留空代理"。
- **R13 设置变更即时生效与缓存一致性**：设置读取有 30s 缓存，多副本部署时各副本生效时间不一致；v1.0 单进程部署，若未来多副本需改为通知机制或缩短 TTL。
- **R14 回填吞吐与上线时间窗（2026-12-05 实测，已消解）**（D19）：OSV 六生态全量实测 **65 条/秒**（369626 条 / 94 分 27 秒），**超过 ≥20 条/秒的目标线**；按此吞吐，六生态 + cvelistV5 全量的首次上线窗口在数小时量级，不需要在 M2 提前评估批量接口或并发数。当前实现是每条记录一个事务（`upsertRecord` 逐条 `pool.Begin`），吞吐受单条往返延迟限制；若 M2 压测显示需要更高吞吐，再考虑批量事务。

### 15.3 确认状态

**已确认（2026-12-04 第二轮，见 D10–D15）**：出网与离线导入、数据范围（OSV 六生态 + 全量历史）、规模基线（4C8G / 十几并发 / 保留全部 raw）、单一固定域名、Embedding/Rerank 走 OpenAI 兼容接口且模型后定、审计日志在 M3 提供只读查询且不自动清理。

**已确认（2026-12-04 第三轮，见 D16–D20）**：系统设置界面可配 Embedding/Rerank 的地址·令牌·模型·维度等信息；admin 可在界面重置他人密码；抓取频率与 User-Agent 可在页面设置；首次全量向量回填必须在上线前完成；支持 HTTP / SOCKS5 代理用于抓取与外网模型 API。

**仍未决（不阻塞任何里程碑）**

1. Embedding / Rerank 的具体模型与向量维度（D14 / C8 已把维度从 M1 迁移中解耦；换模型或维度走 M2-09 重建索引并全量重算）。
2. AVD 抓取的默认频率与 User-Agent 是否需要比 24h / `diting/1.0 (+local)` 更保守（现已在设置页可调，D18）。

## 16. 留给实现者

- 迁移文件的具体切分、索引细节、SQL 写法。
- Go 包内结构、接口签名、错误文案、日志格式。
- 测试策略细节：单元测试（归一化、版本比较、JSON-RPC 核心）、集成测试（迁移、检索、认证流程）、MCP Inspector 手工验证脚本。
- 前端组件拆分、样式与交互细节。
- CI 流水线编排与镜像构建方式。
- 上述"仍未决"项的最终取值（由用户决定后写入文档）。
## 附录 A：PRD 需同步修订的条目

| PRD 位置 | 修订 |
|---|---|
| 2.1 多源 ETL | 明确 OSV 生态范围（npm/pypi/go/maven/debian/alpine）与全量历史；说明部署环境需可出网（可配 HTTP/SOCKS5 代理）；抓取频率、User-Agent、代理改为可在系统设置页调整 |
| 2.3 会话管理 | "MCP 端使用短期 JWT Bearer Token" → 改为独立的静态命名 Bearer Token（DB 管理，可吊销） |
| 2.3 用户管理 | 补 admin 在界面重置他人密码（一次性临时密码 + 强制改密） |
| 2.4 安全中间件 | ③ JWT 验证 → 令牌哈希校验；④ 绑定 127.0.0.1 → `BIND_ADDR` 默认 127.0.0.1:9191 |
| 2.4 降级信号 | 键名加 `com.diting/` 前缀 |
| 2.5 前端 | 去掉"作为 MCP 客户端"；查询走 REST |
| 3 技术栈 | 移除 `golang-jwt/jwt/v5`；前端静态导出由 Go 托管 |
| 5 表结构 | 补漏洞侧表（含 `status`）、`sessions`、`auth_challenges`、`mcp_tokens`、`export_templates`、`system_settings`、`users.role` / `users.must_change_password` 等 |
| 6 配置 | 见 13（新增 `SETUP_TOKEN`、`ETL_OSV_ECOSYSTEMS`、`EMBEDDING_API_KEY`、`RERANK_API_KEY`、`AI_PROXY`、`ETL_PROXY`；`EMBEDDING_DIM` 语义变更；运行时可调项由系统设置覆盖） |
| 8 里程碑 | 补 M0；M1.5 中 JWT 条目改为令牌管理 |
| 9 验收表 | JWT 相关条目改为令牌认证；补 M0 与数据模型相关条目；补审计查询、导出单次上限、固定域名要求、系统设置页、重置他人密码、向量回填完成（pending = 0） |
