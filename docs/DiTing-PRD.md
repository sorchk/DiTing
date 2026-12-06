谛听 (DiTing) 本地漏洞情报站 产品需求文档 (PRD)

    版本: v2.1
    状态: 技术栈锁定 / 待开发
    核心原则: 纯本地闭环、工程确定性优先、AI 增强可选、依赖极简、认证内建、多源可插拔
    变更说明: 基于 v2.0 审查意见重构，核心变更包括：弃用 GoMCP 转自研 Streamable HTTP（对齐 2026-07-28 无状态规范）、新增用户认证体系（密码/TOTP/Passkey）、MCP 层 Bearer Token 对接、认证与 MCP 里程碑重排、新增 AVD 可选爬虫源（P2）及 ETL 源适配抽象层。

1. 产品概述

    产品名称: 谛听 (DiTing) - 本地漏洞情报站

    产品定位: 纯本地化部署、多用户受控访问、以工程确定性为核心的开源漏洞情报聚合与检索系统。

    核心价值: 解决多源漏洞库数据孤岛问题，提供“关键字+语义”双模检索能力。系统默认以纯工程解法保障基础可用性，向量化与重排序作为可选增强模块按需启用。内置完整的多因子认证体系，确保内网环境下的访问可控与操作可审计。ETL 层采用可插拔源适配器设计，结构化 API 源与网页抓取源隔离，单一源故障不阻塞主流程。

    目标用户: 安全工程师、DevOps 运维人员、研发负责人及合规审计人员。

2. 核心功能需求
2.1 多源数据聚合
功能点	优先级	描述与验收标准
ETL 自动化同步	P0	支持每日自动拉取 cvelistV5、NVD API、OSV GCS 全量快照包及 CNNVD XML；数据落库成功率 ≥99%。OSV 侧经 M1 实测确认官方桶不提供增量包（modified.zip / modified.json / all.json 均不存在），增量机制为「全量快照包 + ETag 条件请求短路」，包未变更时整个生态跳过。CNNVD XML 接口的前置条件（是否需要密钥/认证）需在 M1 阶段验证并记录至部署文档。
国内独家漏洞收录	P1	独立存储无 CVE 编号的 CNVD/CNNVD 国内独家漏洞，打上 is_domestic_only 标签。CNVD 作为人工研判补充源；若 CNNVD 认证门槛过高，降级为半自动补充源。
向量异步生成	P1	ETL 结构化落库与 Embedding 生成解耦。新记录先落库（纯工程检索可命中），异步队列消费后生成向量并批量写入 pgvector。向量就绪前，语义检索不可见该记录，不阻塞主流程。
ETL 源适配抽象	P1	ETL 层抽象出 SourceAdapter 接口，区分 APISourceAdapter（结构化接口源）与 HTMLSourceAdapter（网页抓取源）。两类源走同一套下游写入管线。任一适配器故障时跳过该源、不阻塞其他源；失败原因需记录到同步状态（不能静默吞掉，否则缺失的数据无人知晓）。
AVD 可选补充源	P2	通过网页抓取聚合阿里云 AVD（https://avd.aliyun.com）高危/最新漏洞列表，作为中文漏洞信息补充。默认不启用，需在配置中显式开启。仅抓取列表页核心字段（AVD 编号、标题、CWE、披露时间、关联 CVE）——站点列表页没有「漏洞类型」字段，实际抓到的是 CWE。抓取失败静默跳过（失败原因写入同步状态，不静默吞掉）。以关联 CVE ID 作为主关联键；无 CVE 的 AVD 条目打 source=avd 标签，不纳入 is_domestic_only 逻辑。
2.2 智能检索引擎
功能点	优先级	描述与验收标准
结构化模糊匹配（默认）	P0	接收 software_name（模糊）与 version（可选）；通过别名映射 + pg_trgm 实现确定性检索；不依赖任何 AI 模型即可独立运行。P95 延迟 ≤500ms。
语义向量检索（可选）	P1	配置 Embedding 模型时启用；未配置时自动回退纯工程匹配。启用时 P95 延迟 ≤800ms。
语义重排序（可选）	P2	配置 Rerank 模型且请求显式开启时启用；未配置或未开启时保持原始排序；3s 超时自动降级并标记。
多维度排序与分页	P1	默认按 CVSS v3 评分降序；支持按发布时间、漏洞类型排序；单页条数可配置。
索引策略	P1	默认 HNSW（余弦距离）；M2 阶段压测增量写入性能，若每日同步延迟超标则评估 IVFFlat 备选。
2.3 认证与账号体系
谛听自 v0.5.0 起采用**单用户模式**：系统只有一个身份，不设用户表、不做账号注册与角色区分，显示名默认 **DiTing**。账号状态（用户名、密码哈希、OTP 开关、Passkey、恢复码、锁定状态等）统一存放在 `system_settings` 的 `auth.*` 键里；登录只需第一因子密码。
功能点	优先级	描述与验收标准
系统初始化	P0	首次启动未初始化时，用初始化令牌完成一次初始化：设定显示名（默认 DiTing）与密码，密码用 Argon2id 哈希写入 `auth.password_hash`，并置 `auth.must_change_password = TRUE`。已完成初始化后该接口返回 409 `setup_already_completed`。
用户密码认证	P0	第一因子必选。密码使用 Argon2id 哈希存储。登录只需密码，不填用户名；成功后下发 HttpOnly Cookie 会话。未初始化时登录返回 404 `setup_not_configured`。
TOTP 二次认证	P1	可选启用。RFC 6238 标准，6 位数字、30s 窗口、SHA1、±1 步长容差。otp_enabled 仅在成功输入一次有效 TOTP 后置位；未确认时 otp_confirmed_at 为 NULL。生成 8 组恢复码（哈希存储，一次性使用）。密钥与恢复码分别存 `auth.otp_secret`、`auth.recovery_codes`（JSON 数组）。
Passkey 认证	P1	基于 WebAuthn。支持两种模式：①作为第二因子（密码 + Passkey）；②作为独立登录入口（discoverable credentials，无需先输密码）。一个账号可注册多设备。sign_count 每次验证后更新，新值不大于旧值时标记异常。凭证存 `auth.passkeys`（JSON 数组）。
个人中心	P1	修改显示名称（需当前密码；单用户模式无邮箱）；修改密码（需当前密码 + OTP/Passkey）；启用/禁用 OTP（禁用需密码 + 有效 OTP）；注册/删除 Passkey（删除需密码 + 该 Passkey 验证）；查看/重新生成恢复码（需密码 + OTP/Passkey，明文仅展示一次）。
会话管理	P0	Web 端使用 HttpOnly + Secure + SameSite=Lax Cookie 维持会话。MCP 端使用**静态 Bearer Token**（管理员在管理端创建，库中只存 SHA-256 摘要，明文仅创建时展示一次），不复用 Web session cookie。**偏差说明**：原定「短期 JWT（1h）」未采用——内网部署里令牌需要长期有效且可随时吊销，静态令牌 + 管理端吊销更贴合运维实际；详见附录 B。
2.4 MCP 服务层
功能点	优先级	描述与验收标准
Streamable HTTP 传输	P0	自研实现，对齐 MCP 2026-07-28 规范：单端点 POST /mcp，无 Mcp-Session-Id，无独立 GET 流，无 initialize 握手。协议版本与客户端能力通过请求体 _meta 携带。
协议版本协商	P0	支持 MCP-Protocol-Version 头校验（值必须与 _meta 中 io.modelcontextprotocol/protocolVersion 一致，不一致返回 400 HeaderMismatch）。实现 server/discover 端点供客户端探测服务端能力。
JSON 响应优先	P0	M1 阶段仅实现 JSON 响应模式（Content-Type: application/json）。SSE 流式响应作为 P2 可选增强，因谛听查询场景无长耗时进度上报需求。
安全中间件	P0	① Origin 白名单校验（无效则 403）；② MCP-Protocol-Version 校验；③ Bearer Token 校验（比对 SHA-256 摘要，取令牌绑定的创建者注入上下文）；④ 服务端绑定 127.0.0.1。
工具审计	P1	每次 MCP Tool 调用记录 user_id、工具名、参数摘要、响应耗时。日志写入 PostgreSQL audit_logs 表。
降级信号	P0	Tool 响应 _meta 字段包含：enhancement_status（none/embedding/embedding_rerank）、degraded（bool）、degraded_reason（string/null）、transport（如 streamable_http/2026-07-28）。
Gin 桥接	P0	MCP handler 实现 http.Handler 接口，通过 gin.WrapH 挂载至 Gin 路由，保持 MCP 传输层与业务路由解耦。
2.5 前端查询界面
功能点	优先级	描述与验收标准
可视化检索面板	P2	Next.js App Router + shadcn/ui（Base UI preset）。支持表单化查询、增强模块开关、结果表格展示。禁止引入 @radix-ui/* 依赖（CI 中执行 pnpm ls @radix-ui/* 检查）。
登录/个人中心页面	P1	登录页支持密码 + 可选 TOTP / Passkey 入口。个人中心集成 OTP 二维码展示、Passkey 注册触发按钮（自行封装，不引入第三方认证 UI 库）。
增强状态指示	P1	查询结果页展示 enhancement_status，明确告知用户本次结果是否经语义扩展/重排序。
3. 技术栈选型与集成约束
层级	指定技术	集成要点与边界
后端框架	Go + Gin	业务路由使用 Gin。MCP handler 实现 http.Handler，通过 gin.WrapH 桥接，不将 MCP 逻辑写入 Gin Context。
MCP 传输	自研 Streamable HTTP	对齐 2026-07-28 无状态规范。抽象层接口为 HandleJSONRPC(ctx, req) (*JSONRPCResponse, error)，传输细节（JSON/SSE 响应决策）在 HTTP 层处理。
Passkey	github.com/go-webauthn/webauthn v0.18.2	已实现（M1.5-02～04）。relying party 侧凭证验证：注册与断言都走上游协议库，凭据列表存 `auth.passkeys`（JSON 数组），WebAuthn 挑战态存 `auth_challenges.state`。RP ID 与 Origin 必须与实际访问地址严格一致（见部署文档 §3.2 的 WEBAUTHN_RP_ID / WEBAUTHN_RP_ORIGIN）；用 IP 访问时浏览器不允许使用 Passkey，服务端会据此关闭该功能。
TOTP	**自实现**（internal/auth/totp.go，未引入 github.com/pquerna/otp）	RFC 6238 标准实现：6 位数字、30s 窗口、SHA1、±1 步长容差。secret 使用 AES-GCM 加密后存储（密钥来自 OTP_ENCRYPTION_KEY 环境变量），恢复码只存 SHA-256 摘要。自实现的原因：避免为一个 200 行的算法引入第三方依赖（TOTP 依赖极简原则）。
密码哈希	golang.org/x/crypto/argon2	Argon2id，参数：time=3, memory=64MB, threads=4。
JWT	**未引入**（原定 github.com/golang-jwt/jwt/v5）	MCP 改用静态 Bearer Token（摘要校验，见 §2.3 偏差说明），不需要签发与验签。
ETL 爬虫	**未引入**（原定 github.com/gocolly/colly）	AVD 走标准库 net/http + 「行 → 单元格」正则解析，与 API 源的 HTTP 客户端隔离。自定义 User-Agent 已支持。**未引入 DOM 解析库的原因**：AVD 列表页是服务端渲染的表格，正则取单元格足够；站点分页列表有反爬保护（只有首页可稳定抓取），投入 DOM 解析也解决不了分页问题。
向量存储	PostgreSQL + pgvector	HNSW 索引（vector_cosine_ops，m=16, ef_construction=64）。增量写入在 M2 压测，必要时调整 ef_construction 或切换策略。
前端框架	Next.js (App Router)	作为 MCP 客户端与 Web 界面载体。
UI 组件库	shadcn/ui + @base-ui/react	初始化：npx shadcn@latest init -b base。禁止 Radix。OTP 输入、Passkey 按钮自行基于 Base UI primitive 封装。
AI 推理	本地独立服务	Embedding/Rerank 通过 Xinference/FlagEmbedding 等暴露 REST API。Go 后端仅作 HTTP 客户端，不内嵌模型运行时。
4. 非功能性需求

    隐私与安全: 所有数据存储、ETL、Embedding/Rerank 推理及 MCP 通信均在本地内网闭环。认证凭证（密码哈希、OTP secret、Passkey 公钥、恢复码哈希）不得明文落库或外传。

    性能基线:

        纯工程检索 P95 ≤500ms。

        启用向量检索 P95 ≤800ms。

        启用 Rerank 端到端 P95 ≤3s（超时自动降级）。

        MCP 端到端（含认证校验）额外开销 ≤50ms。

    高可用与降级: 系统以“纯工程模式”为最小可运行单元。向量化与重排序为插件式可选组件，故障或禁用时无感回退，通过 _meta.degraded 标记。ETL 层任一源适配器故障不阻塞其他源。

    依赖纯净度: 前端禁止 Radix UI。后端 MCP 传输自研，不依赖 GoMCP。认证相关库限定为上述选型。爬虫库仅用于 P2 可选源，不影响核心链路依赖。

    认证安全: TOTP secret 加密存储；恢复码哈希存储且一次性；Passkey sign_count 克隆检测；MCP Token 短期有效且不可刷新（过期后重新登录获取）。

    合规适配: 导出 CSV/Excel 格式的漏洞清单，字段映射支持用户自定义。不内置固定等保模板，部署文档提供字段对照建议。CNNVD/CNVD 编号映射关系在导出时保持可追溯。

5. 数据库表结构（核心新增/变更）
sql
-- 说明：自 v0.5.0 起本系统为单用户模式，不再有 users / user_passkeys / user_recovery_codes 三张表。
-- 账号状态统一存放在 system_settings 的 auth.* 键里（键名见下表），并由 internal/settings/catalog.go
-- 提供展示元数据（名称、说明、类型、只读标记、排序）。

-- 通用 KV / 系统设置表（承载全部账号状态与系统配置）
CREATE TABLE system_settings (
    key TEXT PRIMARY KEY,                  -- 唯一键，如 auth.username / embedding.base_url
    name TEXT NOT NULL DEFAULT '',         -- 显示用名称
    value JSONB NOT NULL DEFAULT 'null'::jsonb,  -- 值；JSON null 表示未设置
    value_type TEXT NOT NULL DEFAULT 'string'
        CHECK (value_type IN ('string','number','bool','json')),
    default_value JSONB,                  -- 默认值
    description TEXT,                     -- 说明
    group_name TEXT NOT NULL DEFAULT 'system',  -- 分组：auth / embedding / rerank / ai / etl
    is_secret BOOLEAN NOT NULL DEFAULT FALSE,   -- 敏感项，值以 {"enc":true,"data":"<base64>"} 信封加密存储
    is_readonly BOOLEAN NOT NULL DEFAULT FALSE, -- 只读项（账号相关键均为只读）
    sort_order INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_system_settings_group ON system_settings(group_name, sort_order, key);

-- 账号相关键（值存 system_settings，无独立表）
--   auth.username            显示名，默认 "DiTing"
--   auth.user_handle         WebAuthn user handle（base64）
--   auth.password_hash       Argon2id 哈希
--   auth.password_updated_at 密码最近修改时间（RFC3339 UTC）
--   auth.must_change_password 是否强制改密（bool）
--   auth.failed_login_attempts 连续失败次数（number）
--   auth.locked_until        账号锁定截止时间（RFC3339 UTC，未锁定为 null）
--   auth.last_login_at       最近登录时间
--   auth.otp_enabled         OTP 开关（bool）
--   auth.otp_secret          OTP 密钥（加密信封）
--   auth.otp_confirmed_at    OTP 确认时间
--   auth.passkeys            Passkey 凭证列表（JSON 数组）
--   auth.recovery_codes      恢复码列表（JSON 数组，哈希存储）
--   auth.setup_token         系统初始化令牌（加密信封）

-- 审计日志（username 取代 user_id）
CREATE TABLE audit_logs (
    id BIGSERIAL PRIMARY KEY,
    username TEXT NOT NULL DEFAULT 'DiTing',    -- 'DiTing' 或 'system'
    mcp_token_id UUID,
    action TEXT NOT NULL,                  -- 'mcp.tool_call', 'auth.login', 'auth.otp_enable'
    detail JSONB,
    ip INET,
    created_at TIMESTAMPTZ DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_username_time ON audit_logs(username, created_at DESC);

otp_enabled 激活逻辑：系统初始化时用户扫描二维码后输入验证码。服务端验证通过时，在同一个事务中把 system_settings 的 auth.otp_enabled 置为 TRUE、auth.otp_confirmed_at 置为当前时间。验证未通过则不修改任何键，避免“secret 已存但 OTP 未激活”的死锁。
6. 部署配置变量
bash

# 认证
AUTH_JWT_SECRET=<32+字节随机串>
AUTH_SESSION_SECRET=<32+字节随机串>
OTP_ENCRYPTION_KEY=<32字节hex>          # AES-GCM 密钥
WEBAUTHN_RP_ID=localhost                 # 必须与浏览器地址栏域名一致
WEBAUTHN_RP_ORIGIN=http://localhost:8080 # 必须与浏览器地址栏 origin 一致
WEBAUTHN_RP_NAME=谛听

# MCP
MCP_BIND_ADDR=127.0.0.1:8090
MCP_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:8080

# 数据库
DATABASE_URL=postgres://...

# ETL 源开关（P2 可选源默认关闭）
ETL_AVD_ENABLED=false                    # 设为 true 时启用 AVD 网页抓取源
ETL_AVD_CRAWL_INTERVAL=24h               # 抓取间隔

7. 风险与应对
风险点	影响	应对策略
自研 Streamable HTTP 协议细节遗漏	MCP 客户端兼容性问题	M1 阶段使用 MCP Inspector 和 Claude Desktop 做连通性验证；实现 server/discover 确保客户端能探测能力；严格按 2026-07-28 规范校验 MCP-Protocol-Version 头。
Passkey RP ID/Origin 配置错误	WebAuthn 调用被浏览器拒绝	部署文档明确要求 WEBAUTHN_RP_ID 与浏览器实际访问地址一致；开发环境使用 localhost，生产环境使用实际域名。
OTP 用户未完成确认即关闭页面	账户锁定风险	otp_enabled 仅在验证通过后置位；个人中心展示“OTP 未激活”状态提示；提供恢复码作为备用通道。
HNSW 增量写入导致每日同步延迟	ETL 耗时超标	M2 压测；若超标，评估 IVFFlat 或调整 HNSW 参数（增大 ef_construction 或降低 m）。
CNNVD XML 接口需认证	自动化同步无法开箱即用	M1 阶段验证前置条件；若需密钥，部署文档要求用户配置；备选方案：降级为半自动补充源。
AVD 页面结构改版或 WAF 拦截	可选源失效	AVD 为 P2 可选源，默认关闭；抓取失败静默跳过，不阻塞主 ETL；通过 HTMLSourceAdapter 与 API 源隔离；部署文档明确说明该源的非稳定性。
向量/Rerank 服务故障	语义能力不可用	自动回退纯工程匹配；_meta.degraded 标记；前端展示增强模块状态。
Rerank 延迟超标	用户体验下降	默认关闭；3s 超时自动降级并标记。
8. 里程碑规划
M1: 数据底座 + 认证基础 + 自研 MCP 原型

    PostgreSQL 表结构设计（含用户/Passkey/恢复码/审计表）。

    ETL SourceAdapter 接口抽象 + API 源适配器（cvelistV5/NVD/OSV/CNNVD）。

    别名映射表 + 纯工程模糊检索。

    用户注册/登录 API（密码 + Argon2id），Web session 管理。

    自研 Streamable HTTP handler 原型：POST /mcp JSON 响应模式，server/discover，MCP-Protocol-Version 校验，Origin 白名单。

    Next.js + Base UI 脚手架。

    验证 CNNVD XML 接口前置条件。

M1.5: 多因子认证完整实现

    TOTP 配置流程（二维码 + 验证码确认 + 恢复码生成）。

    Passkey 注册/验证（go-webauthn，多设备支持，sign_count 更新）。

    个人中心全部功能。

    MCP Bearer Token JWT 签发与校验中间件。

    登录/个人中心前端页面。

M2: 向量增强 + MCP Tool 集成

    pgvector 集成 + Embedding 异步生成 + 混合检索。

    MCP Tool 封装（查询能力暴露），注入 JWT 校验，工具执行写审计日志。

    未配置 Embedding/Rerank 时的回退机制验证。

M3: 重排序 + 可选源 + 交付

    Rerank 可选集成（Cross-Encoder 后处理 Hook，3s 超时降级）。

    AVD HTMLSourceAdapter 实现（P2 可选源，默认关闭）。

    前端查询界面完善（增强状态指示）。

    部署文档（含 WEBAUTHN 配置、OTP 恢复流程、CNNVD 认证说明、AVD 源启用说明与非稳定性提示）。

    发布 v1.0 开源版本。

9. 功能清单（验收核对表）

认证体系

    用户密码登录/登出
    ☑

    TOTP 启用流程（二维码 + 验证码确认 + 恢复码生成）
    ☑

    TOTP 禁用（需密码 + 有效 OTP）
    ☑

    TOTP 登录验证（密码后二次验证）
    ☑

    Passkey 注册（多设备，命名）
    ☑

    Passkey 登录（作为第二因子）
    ☑

    Passkey 独立登录（discoverable credentials）
    ☑

    Passkey 删除（需密码 + 该 Passkey 验证）
    ☑

    恢复码查看/重新生成（需密码 + OTP/Passkey）（明文只在生成时展示一次，不能再次查看；已上线）
    ☑

    个人中心：修改显示名称/邮箱
    ☑

    个人中心：修改密码（需当前密码 + 二次验证）
    ☑

    审计日志记录认证事件
    ☑

MCP 服务层

    POST /mcp 接受 JSON-RPC 请求，返回 JSON 响应
    ☑

    server/discover 返回服务端能力与版本
    ☑

    MCP-Protocol-Version 头与 _meta 版本一致性校验
    ☑

    Origin 白名单校验
    ☑

    Bearer Token JWT 验证（签名 + 过期）（口径调整为静态 Bearer Token 摘要校验，不签发 JWT，见附录 B）
    ☑

    上下文注入 user_id
    ☑

    Tool 响应 _meta.enhancement_status 字段
    ☑

    Tool 调用审计日志写入
    ☑

    与 MCP Inspector / Claude Desktop 连通性验证通过
    ☑

检索引擎

    纯工程模糊匹配（software_name + version），P95 ≤500ms（实测 P95 263ms）
    ☑

    语义检索启用/禁用切换
    ☑

    未配置 Embedding 时自动回退，degraded=true
    ☑

    Rerank 显式开启，3s 超时降级
    ☑

    按 CVSS 降序 / 发布时间 / 漏洞类型排序
    ☑

    分页参数可配置
    ☑

数据与运维

    ETL 每日自动同步（cvelistV5/NVD/OSV/CNNVD）
    ☑

    SourceAdapter 接口抽象，API 源与 HTML 源隔离
    ☑

    国内独家漏洞 is_domestic_only 标签
    ☑

    向量异步生成不阻塞 ETL
    ☑

    CNNVD XML 接口前置条件验证并记录
    ☑

    AVD 可选源（默认关闭，配置开启后抓取列表页核心字段）
    ☑

    AVD 源抓取失败静默跳过，不影响主 ETL
    ☑

    合规导出（CSV/Excel，字段自定义映射）
    ☑

    部署文档包含 WEBAUTHN_RP_ID/ORIGIN 配置说明
    ☑

    部署文档包含 OTP 恢复码使用说明
    ☑

    部署文档包含 AVD 源启用说明与非稳定性提示
    ☑

附录: 关键命令备忘

```bash

# 前端初始化（锁定 Base UI，排除 Radix）
npx shadcn@latest init -b base

# 依赖检查（CI 中执行）
pnpm ls @radix-ui/* && exit 1 || echo "OK: No Radix UI found"

# 后端依赖（实际使用的全部依赖）
go get golang.org/x/crypto/argon2   # 口令散列（Argon2id）
# 其余原定依赖均未引入，实现改为标准库自研或改口径：
#   pquerna/otp   → TOTP 自实现（internal/auth/totp.go，RFC 6238）
#   golang-jwt   → MCP 改用静态 Bearer Token（摘要校验）
#   gocolly       → AVD 用 net/http + 正则解析（列表页服务端渲染）
go get github.com/gin-gonic/gin    # HTTP 框架
go get github.com/jackc/pgx/v5      # PostgreSQL 驱动
go get github.com/google/uuid       # UUID
go get github.com/go-webauthn/webauthn  # Passkey（WebAuthn）协议栈
```

附录 B: 与实现的偏差对照

本附录记录 PRD 原始设计与当前实现不一致的地方及其理由。实现与本文冲突时，以本文为准。

| # | PRD 原设计 | 当前实现 | 理由 | 影响面 |
| --- | --- | --- | --- | --- |
| B1 | MCP 端用短期 JWT Bearer Token（1h 过期） | 静态 Bearer Token，库中只存 SHA-256 摘要，管理端可吊销 | 内网部署要求令牌长期有效且能随时吊销；签发 JWT 需要密钥轮换与吊销名单，收益不抵成本 | §2.3、§2.4、§9 验收项 |
| B2 | TOTP 用 github.com/pquerna/otp | 自实现 internal/auth/totp.go（RFC 6238，6 位/30s/SHA1/±1 步） | 算法本体约 200 行，为它引入第三方依赖不划算；已用 RFC 官方测试向量校验 | §3、§9 |
| B3 | ETL 爬虫用 github.com/gocolly/colly | net/http + 行/单元格正则 | AVD 列表页是服务端渲染表格，正则足够；站点分页页有反爬保护，DOM 解析也解决不了分页 | §3、§2.1 |
| B4 | AVD 列表页含「漏洞类型」字段 | 实际字段为 AVD 编号、标题、CWE、披露时间、关联 CVE（无类型） | 站点实际渲染内容如此 | §2.1 |
| B5 | Passkey 用 go-passkeys（已进技术栈表） | 改用 github.com/go-webauthn/webauthn v0.18.2（M1.5-02～04 已实现） | go-passkeys 未进入可用版本；上游 go-webauthn 覆盖注册、断言、可发现凭据与克隆检测，且不引入 UI 库 | §3、§9（4 项已勾选） |
| B6 | JWT 技术栈列入 go.mod 依赖清单 | 未引入 | 随 B1 一并取消 | §3、附录 A |
| B7 | 关键字过滤按整段文本相似度（`similarity(...) > 0.15`）匹配 | 按「标题或描述包含关键字」匹配（ILIKE 子串包含；多个词需全部出现、大小写不敏感） | 整段文本相似度阈值实际不成立：真库实测 product='nginx' 的 491 条漏洞加上关键字后只剩 4 条，属于误杀；且 `similarity()` 走不了 trigram 索引，真库实测全表扫描 25 秒。改用 ILIKE 后能命中 `idx_vuln_text_trgm`（Bitmap Index Scan），真库实测 keyword='nginx' 约 22ms | §2.5、§9 验收项 |

尚未落地但已在 PRD 内的项：无（Passkey 全套 M1.5-02～04 与单用户模式 + system_settings 通用 KV 重构均已落地）。
