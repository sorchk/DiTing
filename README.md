# 谛听 DiTing

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go)](https://go.dev)
[![Next.js](https://img.shields.io/badge/Next.js-15-000000?logo=next.js)](web)

**本地漏洞情报站** —— 把多源漏洞数据收进你自己的 PostgreSQL，用结构化检索 + 语义检索查漏洞，并以外部 AI Agent 可用的方式开放给 MCP 客户端。

谛听的原则是**纯本地闭环**：数据落在你自己的库里，检索不依赖任何外部服务，AI 增强是可选的加分项而不是前置条件。

---

## 能力概览

| 能力 | 说明 | 状态 |
| --- | --- | --- |
| 多源 ETL | cvelistV5 / NVD / OSV 每日增量同步（OSV 为全量快照包 + ETag 短路）；CNNVD 走手工导入；AVD 为默认关闭的可选补充源（分页抓 NVD 列表 + 非 NVD 列表，纯 Go 现算风控签名，抓到 CVE 即按 CVE 归一合并） | ✅ |
| 漏洞检索 | 结构化模糊 + 版本区间判定 + 排序分页；关键字按「标题/描述包含」匹配（命中 trigram 索引）；支持按漏洞 ID 精准查询、按数据来源检索；不填条件时返回最近更新的漏洞；真实数据量下 P95 263ms（目标 ≤500ms） | ✅ |
| 账号与认证 | 单用户模式：显示名默认 DiTing，登录只需密码；会话、TOTP 动态口令二次因子、一次性恢复码与 Passkey（WebAuthn） | 密码登录 ✅，TOTP/恢复码 ✅ M1.5-01/05，浏览器实测 ✅ M1.5-09（见 `docs/browser-compat.md`），Passkey ✅ M1.5-02～04 |
| MCP 服务 | 自研 Streamable HTTP MCP（2026-07-28 规范，兼带 2025-11-25 兼容层） | ✅ |
| 管理接口 | MCP 令牌、系统设置（KV 元数据驱动）、审计 | ✅ |
| 语义检索 | pgvector + Embedding（OpenAI 兼容）；未配置/故障/回填未完成时自动降级并标记原因 | ✅ M2 |
| 结果重排 | Cross-Encoder 重排（OpenAI 兼容 `/v1/rerank`）；未配置/超时/异常时保留原排序并标记原因 | ✅ M3-01 |
| 运维与审计 | 同步状态、手动触发同步、向量回填进度；审计日志按动作/时间只读查询 | ✅ M3-04 |
| Web 前端 | Next.js 静态导出，由 Go 内嵌托管；初始化、登录（密码 + OTP / 恢复码 / Passkey 二次因子，Passkey 免密登录）、个人中心（OTP 绑定、恢复码、Passkey 管理）、检索、MCP 服务（工具清单与试调、令牌管理）、系统设置、同步运维、审计日志可用 | ✅ |

## 架构

谛听是**单进程、单端口**（默认 `9191`）：

```
                       ┌──────────────────── 谛听 (Go 单进程) ────────────────────┐
 浏览器 ──── http://localhost:9191 ──▶ │  静态前端（Next.js 静态产物，内嵌）      │
                                       │  REST  /api/v1/**  （前端查询走这里）   │
 AI Agent ── POST /mcp (Bearer Token) ▶│  MCP   /mcp       （给其它 AI 客户端） │
                                       │        │                                │
                                       │        ▼                                │
                                       │  service 层 ──▶ PostgreSQL + pgvector  │
                                       └─────────────────────────────────────────┘
```

- REST 与 MCP 共用同一套 service 层，行为一致。
- MCP 用**静态命名 Bearer Token** 认证，令牌在数据库中管理（管理端创建，明文只显示一次）。
- `/mcp` 同时接受 2025-11-25 及更早的客户端（MCP Inspector、Claude Desktop 等）：这类客户端走 `initialize` 兼容路径，新版 2026-07-28 客户端走无状态严格路径。
- 前端查询走 REST，不走 MCP。

## 依赖

- Go **1.27**（仓库内 `.toolchain/` 提供工具链，见 `docs/README-dev.md`）
- PostgreSQL **18.3** 或更高，启用 `pgvector` 与 `pg_trgm` 扩展
- 可选：Embedding / Rerank 服务（OpenAI 兼容接口），留空即纯工程模式

## 快速开始

```bash
# 1. 准备配置
cp .env.example .env
$EDITOR .env        # 至少填 DATABASE_URL 与 OTP_ENCRYPTION_KEY（32 字节 hex）

# 2. 初始化数据库（远程库需显式确认目标）
source .toolchain/env.sh
./bin/diting migrate --allow-remote

# 3. 构建前端（静态产物内嵌进二进制）与后端
make web-build        # 需要 Node.js 20+ 与 pnpm
make build
./bin/diting serve
```

前端没构建也能启动：根路径会给出提示页，接口层不受影响。

服务默认监听 `127.0.0.1:9191`，对外访问请放在 TLS 反向代理之后。

### 首次使用

1. 准备初始化令牌：配置了 `SETUP_TOKEN` 就以环境变量为准；留空时**首次启动**（系统还没初始化）
   会自动生成一个存进 `system_settings` 并打印到日志（只打印这一次，之后可用 `diting setup-token` 再次打印）。
   `/api/v1/setup` 认的就是这一个令牌。
2. 打开前端（`http://127.0.0.1:9191`），用初始化令牌完成初始化：设定显示名（默认 **DiTing**）与密码
   （后端 `POST /api/v1/setup`）。本系统是**单用户模式**，没有用户表、没有账号列表，
   登录时也只需要密码。
3. 创建 MCP 令牌供外部 AI Agent 使用：管理界面「MCP 服务」页（`/admin/mcp`）点「创建令牌」，
   或用命令行 `diting mcp-token create --name <名称>`（明文只显示一次）。
   同一页的上半部分还列出了本服务提供的 MCP 工具，可直接填参数试调，确认接入前行为是否符合预期。
   创建后对话框会同时给出**可直接粘贴的客户端配置 JSON**，形如：

   ```json
   {
     "mcpServers": {
       "diting": {
         "url": "http://127.0.0.1:9191/mcp",
         "headers": {
           "Authorization": "Bearer dtk_xxxxxxxxxxxx"
         }
       }
     }
   }
   ```

   把这段合并进 MCP 客户端的配置文件（`claude_desktop_config.json`、`.cursor/mcp.json` 等）即可接入。

## 命令一览

| 命令 | 说明 |
| --- | --- |
| `diting serve [--allow-remote]` | 启动 HTTP 服务（REST + MCP 同端口，含 ETL 调度） |
| `diting migrate [--allow-remote]` | 执行数据库迁移 |
| `diting sync [--source <来源>] [--ecosystems <列表>] [--allow-remote]` | 立即触发一次增量同步（与定时调度共用同一适配器与游标） |
| `diting embedding backfill [--batch <条数>] [--workers <并发>] [--limit <条数>] [--backoff <退避>] [--retry-failed] [--allow-remote]` | 向量回填（补 embedded_at 为空的漏洞，可重入、可中断；`--retry-failed` 把已判失败的记录重新排队）。**服务启动后会自动消费队列里已有的待办**，本命令用于一次性大批量回填 |
| `diting embedding rebuild [--dim <维度>] [--allow-remote]` | 换维度重建（丢弃已有向量、重置待办队列，需重新回填） |
| `diting import cvelistv5 [--archive <路径> \| --url <资产地址>]` | 从 cvelistV5 全量归档导入 CVE 记录 |
| `diting import cnnvd <文件或目录>` | 从官方 XML 包手工导入 CNNVD 记录 |
| `diting seed aliases [--allow-remote]` | 写入内置的产品别名种子 |
| `diting mcp-token create --name <名称>` | 创建 MCP 访问令牌（明文只显示一次） |
| `diting mcp-token list` | 列出 MCP 令牌（只显示前缀与使用情况） |
| `diting setup-token [--generate] [--allow-remote]` | 打印初始化令牌；系统未初始化时可生成一个 |
| `diting admin reset-password [--allow-remote]` | 本机破窗：重置系统唯一用户（DiTing）的密码并撤销其会话 |

## 运维与审计

管理端（前端 `/admin/etl` 与 `/admin/audit`，单用户模式下对唯一用户开放）对应这些接口：

| 接口 | 说明 |
| --- | --- |
| `GET /api/v1/etl/sources` | 各漏洞来源的启用状态、最近同步状态与条数、最近一次同步结果 |
| `POST /api/v1/etl/sources/{name}/sync` | 手动触发某个来源的同步（异步，立即返回；已在跑则 409） |
| `GET /api/v1/etl/backfill` | 向量回填进度（待处理/处理中/已完成/失败、模型与维度） |
| `GET /api/v1/audit-logs` | 审计日志只读查询，可按动作与时间范围过滤、分页 |
| `GET /healthz` | 健康检查，不鉴权，供反向代理与容器探针使用 |

手动触发的同步会写审计事件（`etl.sync_start` / `etl.sync_end` / `etl.sync_failed`），可在审计页查到操作者与结果。

「同步中」判定看的是**有没有实例真的在跑**（PostgreSQL advisory lock，跨实例有效），不是数据库里那个 `running` 状态值：进程被重启或杀掉后遗留的 `running` 记录会被判为「已中断」，界面显示失败而不是一直显示「同步中」，手动触发也不再被 409 挡住；服务启动时会把这些残留记录自动收尾（不会误伤其它实例正在跑的同步）。多实例连同一个数据库时，同一来源同一时刻只会有一个实例在同步。详见 `docs/deployment.md` §10.6。

**ETL 抓取超时**：抓取漏洞源的包体很大（NVD 单页 JSON 数十 MB、OSV 生态包最大约 214MB），所以抓取用的不是「整体超时」而是**空闲读超时**——连续 `ETL_HTTP_TIMEOUT`（默认 `60s`）没收到任何响应数据才判定为卡死。慢速但持续有数据的下载不会被误杀（否则会报 `context deadline exceeded (Client.Timeout ... while reading body)`），卡死的连接则会被掐断。读体失败（连接重置、网络抖动）会自动退避重试；响应体超过 64MB 上限时会自动调小分页重试。

**向量回填自动消费**：服务启动后会常驻消费 `embedding_jobs` 里已有的待办（ETL 同步入库的新漏洞自动排队、自动回填），不需要再手工跑 `diting embedding backfill`。消费范围只限队列里已有的待办，启动时不会做全量入队；已判失败的记录不自动重排，仍需 `--retry-failed` 手工捞回。开关与调参（环境变量）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `EMBEDDING_AUTO_BACKFILL` | `true` | 设为 `false`（或 `0`）关闭自动消费 |
| `EMBEDDING_BACKFILL_WORKERS` | `4` | 并发消费数 |
| `EMBEDDING_BACKFILL_BATCH` | `32` | 单个消费者每轮取的任务条数 |
| `EMBEDDING_BACKFILL_MAX_ATTEMPTS` | `3` | 单条任务的重试上限，超过记 `failed` |
| `EMBEDDING_BACKFILL_BACKOFF` | `10s` | 失败重试的退避时长 |
| `EMBEDDING_BACKFILL_IDLE_INTERVAL` | `5s` | 队列无进展时的轮询间隔 |

详见 `docs/deployment.md` §11.2。

## 管理端

管理端页面与其对应接口（单用户模式下系统只有一个身份，管理端对唯一用户开放）：

| 页面 | 接口 | 说明 |
| --- | --- | --- |
| `/admin/mcp` | `GET /api/v1/mcp/tools`、`POST /api/v1/mcp/tools/test`、`/api/v1/mcp-tokens` | MCP 服务：上半部分列出本服务提供的 MCP 工具并可直接试调（填参数 → 运行测试 → 看结构化结果），下半部分是 MCP 令牌管理：列出、创建（**明文只显示一次**）、吊销；旧地址 `/admin/tokens` 会自动跳转到本页 |
| `/admin/settings` | `/api/v1/settings`、`/api/v1/settings/test` | 系统设置：分组展示、保存、清除单项、连通性测试 |
| `/admin/etl` | `/api/v1/etl/*` | 同步运维：数据源状态、手动触发同步、向量回填进度、点「累计条数」查看该来源已入库明细（分页 20 条 / 名称编号模糊搜索 / 按漏洞时间排序）；明细窗口为宽弹窗（1152px），表格列完整显示、窗口更窄时横向滚动；支持导入的来源（CNNVD）显示「导入」按钮：选官方 XML 包上传即入库，带进度条与逐文件结果 |
| `/admin/audit` | `/api/v1/audit-logs` | 审计日志：按动作与时间范围只读查询 |

系统设置的取值口径是**库中设置优先、环境变量兜底**：`null` 表示清除该项、回到环境变量口径。
敏感项（向量服务与重排服务的 API Key）存库加密，接口只回显「是否已配置」与末尾提示，不回显明文。
向量维度（`embedding.dim`）只读——改维度必须走 `diting embedding rebuild` 重建（设计与实现见 docs/superpowers/specs）。

## 漏洞检索

### MCP 工具 `search_vulnerabilities`

MCP 只对外提供**一个**检索工具，参数只有三个：

| 参数 | 说明 |
| --- | --- |
| `software_name` | 软件名称（必填优先）。用于确定检索范围：软件未被收录时返回空结果并说明原因，不做全库近似兜底 |
| `version` | 软件版本号。给出后只返回与该版本相关的漏洞，命中档位见结果里的 `version_match`（`exact` / `range` / `unknown`） |
| `keyword` | 其他相关文字：漏洞现象、软件描述、漏洞描述等。用于结果排序与语义匹配 |

- **检索规则**：先按软件名确定受影响范围（别名 → 产品名 → 库内模糊名），再按版本判定，
  然后在范围内做多路召回（产品 / 关键词 / 向量语义）并用 RRF 融合，最后用重排模型精排，
  按「重排分 → 融合分 → 关键词覆盖 → 版本档位 → CVSS → 发布时间」排序，**最多返回 20 条**。
- **没有符合条件的漏洞时返回空结果**（`items` 为空数组），并在 `reason` 里说明结论分类
  （`ok` / `no_match_for_product` / `version_not_affected` / `product_unresolved` / `ambiguous_product`），
  这属于正常结果而不是错误。
- **PoC 字段**：每条结果都带 `poc` 对象（`available` / `confidence` / `evidence` / `urls` / `summary`），
  在检索层从各来源的原始记录派生（源官方标记优先，其次引用链接特征）。库内基本没有 PoC 正文，
  `summary` 多数为空——宁可空着也不编。PoC 默认不参与排序，只有当 `keyword` 表达可利用意图
  （PoC / exploit / 可利用 / 利用链 / 复现 等）时才作为提升信号。
- **不再提供 `get_vulnerability` 工具**：漏洞详情随检索结果一起返回，需要按编号精确查询时走 REST 检索接口的 `id` 参数。

### REST 检索接口

`POST /api/v1/vulnerabilities/search`（前端 `/search`）的检索条件：

| 参数 | 说明 |
| --- | --- |
| `software_name` | 产品名，可命中别名表（如 `nginx` 命中 `Nginx Plus`）；配合 `version` 做版本区间判定 |
| `version` | 目标版本：版本区间命中记 `range`，精确匹配记 `exact`，无法判定记 `unknown`（宁不过滤不误过滤） |
| `keyword` | 标题或描述包含该关键字（子串包含、大小写不敏感，命中 trigram 索引） |
| `id` | 漏洞 ID 精准查询：规范编号（`CVE-` / `CNNVD-` / `CNVD-`）、数据源自己的编号（如 `GHSA-xxxx`、`GO-2022-0387`）或内部 UUID；大小写不敏感 |
| `source` | 数据来源（`cvelistv5` / `nvd` / `osv` / `avd` …），大小写不敏感；也可以直接填来源编号 |
| `sort` | `published_desc`（默认）/ `cvss` / `published_asc` / `type` |
| `page`、`page_size` | 分页，每页最多 100 条 |
| `include_withdrawn` | 为真时同时返回 `withdrawn` / `rejected` 记录（默认只返回 `active`） |

- **不填任何条件是合法请求**：返回最近更新的漏洞（默认按发布时间倒序）。多源归一后 NVD 等来源的历史记录会被合并为重复条目（状态 `rejected`），因此按这些来源检索默认看不到内容，需勾选「已撤回漏洞」。
- **默认排序**为发布时间倒序，REST 与界面两处口径一致（MCP 工具走上面那套高精度检索规则）。
- **结果带钻取信息**：每条结果的 `sources` 给出各来源的编号明细（来源名 + 源内编号），`ref_urls` 给出各来源给出的详情页地址。检索页把编号渲染成链接——点 AVD 编号跳阿里云漏洞库详情，点 CVE 编号跳 CVE 官方记录，同一条漏洞的多个来源可以互相跳转。

## 持续集成

`.github/workflows/ci.yml` 定义两条主线，与本地 Makefile 一一对应：

| 任务 | 内容 | 对应本地命令 |
| --- | --- | --- |
| 后端 | gofmt + `go vet` + 全量单元测试 + 构建 | `make lint` / `make test` / `make build` |
| 前端 | Radix 依赖检查 + ESLint + 类型检查 + 静态导出构建 | `cd web && pnpm run check` |

单元测试需要真实 PostgreSQL：绝大多数用例会在独立 schema 里跑真实迁移与真实 SQL。
CI 用 `pgvector/pgvector:pg16` 服务容器并预装 `vector` 扩展（迁移 0007 起需要）。

## 发布流程

发布由 GitHub Actions 手动触发（`.github/workflows/release.yml`）：Actions 页面 → `Release` 工作流 → `Run workflow`，填参数即可。

| 输入 | 默认 | 说明 |
| --- | --- | --- |
| 发布标签 | 空 | 要发布的 Git 标签；**留空自动取版本号最高的 `v*` 标签**。标签不存在会直接失败，并列出全部可用标签 |
| 保留几个发布 | 3 | 发布后自动删除超出的旧 Release（草稿不参与排序也不删除）；可勾选同时删除对应 Git 标签 |
| 同时删除旧标签 | 否 | 清理旧 Release 时把它的标签一并删掉 |
| 先建草稿 | 否 | 先建为草稿 Release，人工确认内容后在页面上点 Publish |
| 演练模式 | 否 | 只打印将要创建/删除的内容，不做任何实际变更 |

流水线做的事：

1. 检出所选标签对应的代码；
2. 构建 Next.js 静态导出并拷入 `internal/web/dist`（`embed.FS` 需要）；
3. `gofmt` + `go vet` 静态检查；
4. 交叉编译五个平台的二进制（`linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64`），版本号由标签注入；
5. 每个平台打一个独立压缩包（内含二进制 + LICENSE + README）并生成 `SHA256SUMS.txt`；
6. 创建 GitHub Release，发布说明自动取 `CHANGELOG.md` 中对应版本的小节；
7. 清理旧 Release，只保留最近 N 个。

命令行触发（带交互式选标签）：

```bash
./scripts/release.sh              # 交互式选标签
./scripts/release.sh v0.7.3       # 直接指定标签
./scripts/release.sh --dry-run    # 只演练，不改动任何东西
./scripts/release.sh --draft      # 先建草稿
KEEP=5 ./scripts/release.sh       # 保留最近 5 个发布
```

## 数据库注释

库里的 15 张表与 129 个字段都带中文注释（迁移 `0009_table_comments`）：表注释说明这张表的职责，
字段注释说明这一列的语义、取值范围与关键约定（例如 `severity` 的取值集合、
`system_settings.value` 在 `is_secret` 为真时存的是密文）。查库时直接看注释即可：

```bash
psql "$DATABASE_URL" -c '\d+ vulnerabilities'   # 带注释的表结构
psql "$DATABASE_URL" -c "SELECT obj_description('vulnerabilities'::regclass, 'pg_class')"
```

## 目录结构

```
cmd/diting/            命令行入口（serve / migrate / sync / import / seed / setup-token / admin / embedding）
internal/config/       配置加载与校验
internal/store/        数据库连接与迁移执行器
internal/domain/       领域模型、ID 归一、合并规则
internal/etl/          ETL 管线与各来源适配器
internal/embedding/    Embedding 客户端（OpenAI 兼容）
internal/vector/       向量队列 worker、回填进度与换维度重建
internal/search/       检索服务
internal/auth/         密码哈希与会话
internal/api/          REST 接口
internal/mcp/          MCP 服务（JSON-RPC + HTTP 传输）
internal/settings/     系统设置与代理客户端
internal/version/      版本区间匹配
internal/cvss/         CVSS 向量解析
internal/web/          前端静态产物的 embed 托管
web/                   前端源码（Next.js App Router，静态导出）
docs/                  设计与计划文档、数据库升级脚本
```

## 文档

- 部署文档：`docs/deployment.md`（内网运维独立上线手册：环境变量、反向代理、初始化与破窗、MCP 接入、磁盘预算、备份、故障排查、上线安全清单）
- 设计文档：`docs/superpowers/specs/2026-12-04-diting-design.md`
- Passkey 设计文档：`docs/superpowers/specs/2026-12-06-diting-passkey-design.md`
- 实施计划：`docs/superpowers/plans/2026-12-04-diting-m1-backend.md`
- 开发说明：`docs/README-dev.md`
- 前端说明：`docs/web-frontend.md`
- 数据来源说明：`docs/etl/`
- 浏览器兼容性实测：`docs/browser-compat.md`（二次因子各流程、账号锁定与破窗、各管理页渲染的实测结论）
- 检索性能实测：`docs/perf/hnsw-benchmark.md`（HNSW 延迟与召回对照）
- 变更日志：`CHANGELOG.md`

## 许可

本项目采用 [MIT](LICENSE) 协议开源，Copyright © 2026 sorchk。

在 MIT 协议下，你可以自由地使用、复制、修改、合并、发布、分发、再授权与销售本项目的副本，唯一的义务是在再分发时保留版权声明与许可声明。
