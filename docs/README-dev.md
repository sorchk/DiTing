# 开发说明

## 环境

| 组件 | 说明 |
| --- | --- |
| Go | 仓库内自带工具链 `.toolchain/go`（linux/arm64，Go 1.27） |
| 数据库 | 项目自有 PostgreSQL 实例，连接串写在 `.env` 的 `DATABASE_URL` |
| 扩展 | `pgvector`（向量）与 `pg_trgm`（模糊检索） |

### 加载工具链

`/home` 只读、`/tmp` 每次命令后清空，所以 Go 工具链与模块缓存都放在仓库内。**每条命令前都要先加载环境**：

```bash
cd /home/sorc/workspaces/DiTing
source .toolchain/env.sh     # 设置 PATH / GOPATH / GOMODCACHE / GOCACHE
```

`env.sh` 会把 `GOMODCACHE`、`GOCACHE` 指向仓库内的 `.toolchain/` 目录，避免依赖只读的系统目录。

## 配置

```bash
cp .env.example .env
$EDITOR .env
```

- `.env` **不入库**（已在 `.gitignore` 中）。
- 所有配置项与设计文档 §13 一一对应；`internal/config.LoadFromEnv` 会做校验，失败时返回错误且不返回半成品配置。
- 关键项：`DATABASE_URL`、`OTP_ENCRYPTION_KEY`（32 字节 hex）、`BIND_ADDR`（默认 `127.0.0.1:9191`）、`PUBLIC_ORIGIN`、`SETUP_TOKEN`。
- `SETUP_TOKEN` 可选：留空时 `serve` 首启（库里还没有用户）会生成初始化令牌、存进 `system_settings`
  并打印到日志，`diting setup-token` 可再次打印；环境变量配置时以环境变量为准。

## 数据库

```bash
# 执行迁移（远程库必须显式确认目标）
./bin/diting migrate --allow-remote

# 只看会执行什么
./bin/diting migrate --allow-remote --dry-run   # 若已实现
```

- 迁移 SQL 位于 `internal/store/migrations/`，由 `internal/store/migrate.go` 内嵌执行，带 advisory lock 与校验和。
- `docs/db/` 下有等价的**人工升级脚本**（文件名格式：`年-月-日-v当前版本号-功能名.sql`），用于手工执行场景。
- `internal/store/migrate_test.go` 会把两条路径分别建库执行并**逐列 / 逐约束 / 逐索引比对**，防止文档脚本与内嵌迁移走样。
- 表与字段的中文注释写在迁移 `0009_table_comments.sql` 里（`COMMENT ON` 天然幂等）。该迁移一旦发布到目标库就不可再改（迁移器校验 checksum），此后新增表或字段需要另开一个迁移补上注释，不要回头改 0009。

### 测试隔离

- 集成测试统一使用 `internal/testsupport.NewTestDB`：在 `diting` 库里建独立 schema `diting_test_<pid>_<nano>`，测试结束自动 `DROP SCHEMA CASCADE`。
- **严禁**对 `public` schema 做任何写操作；`diting migrate` 之外不要手工执行 DDL。
- 测试账号没有 `CREATEDB` 权限，因此隔离靠 schema 而不是独立数据库。

## 跑测试

```bash
source .toolchain/env.sh
set -a; . ./.env; set +a      # 测试需要 DATABASE_URL

go test ./... -count=1         # 全量
go test ./internal/mcp/ -v    # 单包
go vet ./... && gofmt -l internal/ cmd/   # 静态检查（gofmt 不要带 "."，会扫到 .toolchain）
```

- **SKIP 不等于通过**：用例被跳过时要查明原因（通常是环境变量没加载）。
- 性能基准默认关闭，显式开启：`DITING_BENCH=1 go test ./internal/search/ -run TestSearchP95`。

### 真实上游冒烟（`-tags live`）

默认测试全部用 fixture、不联网；以下用例走**真实上游**，用来发现"fixture 与上游
真实形态不符"的问题（上游改版、字段可选性被误当成必填）。发布前建议跑一次：

```bash
go test -tags live ./internal/etl/adapters/cvelistv5/ -run Live -v -timeout 15m
go test -tags live ./internal/etl/adapters/nvd/ -run Live -v -timeout 15m
go test -tags live ./internal/etl/adapters/osv/ -run Live -v -timeout 20m
go test -tags live ./internal/etl/ -run Live -v -timeout 20m   # 真实数据跑完整落库路径
```

- 这些用例会真的访问 cvelistV5 / NVD / OSV，需要出网；NVD 无 API Key 时限速严格，用例只取单页。
- OSV 用例下载 Go 生态全量包（约 13 MB）。
- `internal/etl` 的那条会在隔离 schema 里建库、跑完整管线和写入，不碰 public。

## worktree 并行开发

```bash
git worktree add .worktrees/taskN -b feat/taskN
cp .env .worktrees/taskN/          # worktree 不共享未跟踪文件
cd .worktrees/taskN
```

- worktree 副本内**不要执行 git 写操作**（`.git` 指向共享 gitdir，容易误改主分支 HEAD）；提交回主分支由主工作区统一执行。
- `.worktrees/` 已写入 `.git/info/exclude`，不会入库。

## MCP 手工验证

服务启动后（`./bin/diting serve`），用 MCP Inspector 连 `http://localhost:9191/mcp`：

1. 创建 MCP 令牌（明文只显示一次）：`./bin/diting mcp-token create --name inspector --allow-remote`；
   M1 阶段还没有管理界面，管理界面的令牌创建随前端一起提供。
2. Inspector 里把 Authorization 头设为 `Bearer <令牌>`。
3. 调用 `server/discover`，应返回 `supportedVersions: ["2026-07-28"]` 与 `io.modelcontextprotocol/serverInfo`。
4. 调用 `tools/list`，应看到 `search_vulnerabilities`（唯一的工具），它带 `inputSchema`（`software_name` / `version` / `keyword` 三个参数）与 `outputSchema`。
5. 调用 `tools/call`，结果里 `_meta` 应包含：
   - `com.diting/enhancement-status`（M1 恒为 `none`）
   - `com.diting/degraded`（恒为 `false`）
   - `com.diting/degraded-reason`
   - `com.diting/transport`（`streamable_http/2026-07-28`）
   - `com.diting/reason`（检索结论分类：`ok` / `no_match_for_product` / `version_not_affected` / `product_unresolved` / `ambiguous_product`）
   - `com.diting/pool-truncated`（候选池是否被截断）
   - `com.diting/product-match`（产品命中级别：`alias` / `product` / `trigram`）

### 协议注意事项

- 每个 POST **必须**带 `MCP-Protocol-Version` 头，且与 body `_meta` 里的 `io.modelcontextprotocol/protocolVersion` 一致；头缺失或两者不一致都是 HTTP 400 + `-32020`（`HeaderMismatch`）。
- 版本本身不受支持才是 HTTP 400 + `-32022`（`UnsupportedProtocolVersion`）——两者要分清：头缺失不是"版本不支持"，报错码给错会让客户端误以为换版本就能重试。
- 请求头 `Mcp-Method` 必须与 body 的 `method` 一致，否则 HTTP 400 + `-32020`。
- `tools/call` 还必须带 `Mcp-Name` 头，且与 `params.name` 一致。
- `_meta` 的 `io.modelcontextprotocol/protocolVersion` 与 `io.modelcontextprotocol/clientCapabilities` 都是**必填**字段，缺失（或 `clientCapabilities` 不是对象）按 malformed request 拒绝：HTTP 400 + `-32602`（`InvalidParams`）。
- 每个成功结果的 `_meta` 都带 `io.modelcontextprotocol/serverInfo`，每个 result 都带 `resultType: "complete"`。
- 令牌无效、已吊销、已过期统一返回 HTTP 401，响应头 `WWW-Authenticate: Bearer realm="diting", error="invalid_token"`（**不带** `resource_metadata`——本服务用静态令牌，不提供 OAuth 资源服务器元数据）。

### 旧版客户端兼容层（2025-11-25 及更早）

官方 MCP SDK（MCP Inspector、Claude Desktop 等都用它）目前仍停留在 `2025-11-25`：只会发 `initialize`，不带任何 `Mcp-*` 头。为了让这些客户端能连上，`/mcp` 保留一层兼容层（实现见 `internal/mcp/legacy.go`，口径见设计文档 §8.5）：

| 请求特征 | 走哪条路径 |
| --- | --- |
| 版本头是 `2026-07-28`，或 body `_meta` 声明 `2026-07-28` | 2026-07-28 严格路径（漏带头会明确报 `-32020`） |
| 版本头是已知旧版本（`2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`） | 兼容层 |
| 完全没有版本信息 | 兼容层 |
| 版本头是未知版本 | 严格路径，返回 `-32022` |

兼容层行为：`initialize` 协商版本（不认识的版本回落 `2025-11-25`）并签发 `Mcp-Session-Id`；`notifications/*` 回 202；支持 `ping`、`tools/list`、`tools/call`；结果不带 `resultType`，`tools/call` 回 `content` 文本块 + `structuredContent`，工具级失败（如查不到漏洞）用 `isError: true`。会话 1 小时过期，过期后回 404 让客户端重新握手。不实现旧版 GET SSE 流与 `resources/*`、`prompts/*`（GET /mcp 仍 405）。

### 用官方 Inspector 实测

```bash
# 一次性安装（装在仓库内：$HOME 只读）
cd .mcpcheck && npm_config_cache=$PWD/.npm-cache npm install @modelcontextprotocol/inspector

# 先起 serve，并铸造令牌：diting mcp-token create --name inspector --allow-remote
INSPECTOR=./.mcpcheck/node_modules/.bin/mcp-inspector
TOKEN=dtk_xxx
$INSPECTOR --cli --transport http --server-url http://127.0.0.1:9191/mcp \
  --header "Authorization: Bearer $TOKEN" --method tools/list
$INSPECTOR --cli --transport http --server-url http://127.0.0.1:9191/mcp \
  --header "Authorization: Bearer $TOKEN" --method tools/call \
  --tool-name search_vulnerabilities --tool-arg software_name=nginx --tool-arg version=1.5.0
```

`--tool-arg` 的值是纯数字时会按 JSON 数字发送（`version=1.5` 会变成数字 `1.5` 并被工具拒绝），版本串请写成 `1.5.0` 这类非数字形式。

`bash .smoke/inspector.sh` 把上述流程跑全：建隔离 schema、迁移、灌数据、初始化管理员、铸造令牌、Inspector 调 `tools/list` 与 `tools/call`，并断言审计里有 `mcp.tool_call` 且 `public` schema 未被触碰。

### 初始化接口的令牌怎么传

`POST /api/v1/setup` 只接受 `X-Setup-Token` 请求头或请求体的 `bootstrap_token` 字段（不是 `token`）；令牌来源优先级：环境变量 `SETUP_TOKEN` > `system_settings` 里的 `auth.setup_token`。

## 前端

前端源码在 `web/`，技术栈与页面清单见 `docs/web-frontend.md`。

```bash
# 依赖安装与构建（Node.js 20+ / pnpm）
make web-install
make web-build      # 产出 web/out/ 并拷贝到 internal/web/dist（供 embed.FS 打包）
make web-check      # Radix 检查 + ESLint + 类型检查 + 构建
make web-dev        # 开发服务器 3000，/api 与 /mcp 代理到 127.0.0.1:9191
```

- 前端**禁止 Radix UI**：`web/scripts/check-no-radix.mjs` 扫描 `package.json` 与锁文件，`pnpm check` 里会跑。
- `pnpm` 的 store 目录要放在仓库内（`/home` 只读）：`pnpm config set store-dir <仓库内路径>`，或写进不入库的 `web/.npmrc`。
- 开发期联调：先 `./bin/diting serve` 起后端（9191），再 `make web-dev`；后端地址可用 `DITING_API_ORIGIN` 覆盖。
- 构建产物不入库：`web/out/`、`internal/web/dist/`（除 `.gitkeep`）都在 `.gitignore` 里。
