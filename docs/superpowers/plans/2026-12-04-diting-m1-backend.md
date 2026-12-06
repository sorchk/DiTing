# 谛听 M1 后端底座 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付谛听 M1 后端：可运行的 Go 服务（单端口 9191），含 PostgreSQL 迁移、四个漏洞源的 ETL、归一化与合并、纯工程检索、密码认证与会话、系统设置、以及自研 MCP（2026-07-28）服务端。

**Architecture:** 单进程单端口。`cmd/diting` 启动 Gin，`/api/v1/*` 走 REST handlers，`/mcp` 挂 `mcp.Handler`（实现 `http.Handler`，经 `gin.WrapH`），两者共用同一个 `search.Service` 与同一批 `internal/*` 领域服务。数据落 PostgreSQL 18.3（远程实例）+ pgvector，迁移为顺序 SQL 文件由进程启动时执行。

**Tech Stack:** Go 1.27（arm64）、Gin v1.10、pgx v5、golang.org/x/crypto（Argon2id）、golang.org/x/mod（semver）、PostgreSQL 18.3 + pgvector + pg_trgm。MCP 2026-07-28 **自研**，不使用官方 SDK。

**Spec:** `docs/superpowers/specs/2026-12-04-diting-design.md`（PRD：`docs/DiTing-PRD.md`）

---

## 执行状态（2026-12-04 更新）

**Task 1–16 全部完成并合入主分支。** 本文正文保持计划原文，各 Step 的 `- [ ]` 勾选框是
执行时的临时标记，未回填；实际完成情况与证据见
`.superpowers/sdd/2026-12-04-diting-m1-backend/progress.md` 的过程账本。

已交付并可运行的能力：

- `cmd/diting` 子命令：`serve`、`migrate`、`import cvelistv5`、`import cnnvd`、`seed aliases`、
  `setup-token`、`admin reset-password`、`mcp-token create|list`；远程库目标一律需 `--allow-remote`。
- 单端口服务：`/api/v1/*` REST（认证/会话/用户管理/自助改密/检索）与 `/mcp`（MCP 2026-07-28）
  同进程同端口，启动即迁移，后台 ETL 调度（advisory lock 防并发）。
- 四个数据源：cvelistV5、NVD、OSV 自动增量同步；CNNVD 走官方 XML 包手工导入
  （`diting import cnnvd`，不逆向其签名校验）。
- 验证基线：18 个包单测全绿、`go vet` 干净、端到端烟测 28 项断言通过（REST + MCP 全链路）、
  三个上游 `-tags live` 真实数据用例通过。

**收尾阶段由整分支评审发现并修复的缺陷**（均非 16 个任务子代理引入的笔误，而是计划本身没覆盖到的装配缺口）：

1. `serve` 曾是打印占位符的桩、`git grep ListenAndServe` 在主仓零命中 → 补齐真实服务装配。
2. 无任何 MCP 令牌铸造入口 → 新增 `mcp-token create|list` 与 `internal/mcp/tokens.go`。
3. `seed aliases` 只存在于 worktree → 接线进 `cmd/diting`。
4. 配置里有 `ETL_SYNC_INTERVAL` 但无调度器 → 新增 `internal/etl/sched.go`（advisory lock + 抖动）。
5. 初始化令牌闭环断裂：`/setup` 只认 `SETUP_TOKEN` 环境变量，README 承诺的
   「启动自动生成并打印」从未实现 → `api.Deps.BootstrapToken` + `serve` 内 `bootstrapSetupToken`。
6. cvelistV5 受影响产品在 CNA 只给 `packageName` 时产出空产品名 → 用 `packageName` 兜底。

**M1-19 处置结论（2026-12-05）**：官方 MCP SDK 1.32.2 只到 `2025-11-25`（无 `server/discover`、
不带 `Mcp-Method`），Stock 客户端连不上 2026-07-28 严格路径。按用户选择实现**旧版兼容层**
（`internal/mcp/legacy.go`，设计文档 §8.5），并用官方 MCP Inspector 2.17 的 CLI 模式实测通过
`tools/list` 与 `tools/call`（脚本 `.smoke/inspector.sh`，含审计与 `public` 未被触碰的断言）。
严格路径行为未放松：漏带版本头仍 `-32020`，未知版本仍 `-32022`。

**迁移已应用到 `public`**（2026-12-05，经用户明确指示后执行）：`diting migrate --allow-remote`
应用 4 个迁移，远程库 `public` 现有 17 张表、46 个索引、12 个外键，扩展 `pg_trgm` / `vector` /
`plpgsql` 就位；重复执行输出「已应用 0 个迁移」，幂等。启动连通性已验证：`diting serve` 正常监听
9191，`GET /api/v1/auth/me` 返回 401（未带凭据，符合预期）。

## 收尾补做（2026-12-05，v0.2.0）

M1 收尾后补做了一轮 OSV 链路的实测与修复，产出 v0.2.0：

**修掉的两个数据不完整缺陷**（都是实跑全量时才暴露的，测试造不出来）：

1. **窗口续传重复读取**：窗口读取用「已消费计数」兼当「已扫描序号」，起点处条件恒为假 →
   第一个 entry 永远跳不过去，每个窗口都在重读前 5000 条同样的 advisory。实跑证据：npm
   抓取计数涨到 8.5 万，库里却只有 5000 条不同记录，后 5 万条全在覆盖前 5000 条。
   改成独立的「已扫描条数」计数器后 entry 序号正确推进。
2. **生态被永久跳过**：续传用的 ETag 与「已完整入库快照」的 ETag 共用一个游标键，生态半途中断后
   下一轮拿未跑完的 ETag 做条件请求，包没变回 304 → 该生态剩余数据再也补不齐且**没有任何报错**
   （典型表现「npm 只有前 11 万条，后 12 万条永远不来」）。拆成 `osv_etag:<生态>`（只用于续传
   判包体变化）与 `osv_done:<生态>`（只在完整入库后写入、唯一可做条件请求的依据）。

**新增**：`diting sync` 一次性触发命令（与定时调度共用适配器工厂、游标与 advisory lock）；
适配器部分失败的上报通道 `etl.ExtraKeyErrors`（管线据此把本次同步记 `failed`，不再把少了一整个
生态的同步记成成功）；迁移 `0005_affected_products_ecosystem`（唯一键纳入 ecosystem，修复跨生态
同名产品互相覆盖）。

**实测结论**（详见 `docs/etl/osv.md`）：OSV 六生态全量 369626 条 / 94 分 27 秒 / **65 条/秒**
（超过 R14 的 ≥20 条/秒目标线）、失败 0；三表合计 2103 MB（在 D12 的 5–15 GB 预算内）；
第二轮同步 2.26 秒、0 条（全 304 短路）。同时确认 **OSV 不存在增量包**（`modified.zip` 等全部
404），"ETag 短路"是当前唯一可行的增量机制 —— PRD 第 21 行的"OSV GCS 增量包"表述需要修订。

## 收尾补做二（2026-12-05，v0.3.1）：检索延迟

M1 验收项"纯工程检索 P95 ≤500ms"在真实数据量下并不成立，补做一轮检索性能改造：

**实测基线**（真实库：vulnerabilities 65.7 万行 / affected_products 118 万行，40 个高频产品
样本，`internal/search/live_latency_test.go`）：**P50=6.79s P95=7.58s MAX=7.64s**。

**四处根因**（都是"写法上看着对、planner 上完全走不到索引"那一类）：

1. `similarity(alias_norm, $1) > 0.3` 不受 pg_trgm 的 GIN 索引支持 → 全表扫描。改用 `%`
   运算符（已实测与 `similarity() >` 阈值 的命中集完全一致），阈值用
   `SET LOCAL pg_trgm.similarity_threshold` 对齐到代码常量。
2. `v.id::text = ANY($1::text[])` 把 uuid 转成文本比较，用不了主键索引 → 2.3 万个 ID 要
   65 秒。改成 uuid 比较后 231 毫秒。
3. 受影响产品的几十万行被整批拉回应用层做版本判定。改为按"版本元组"去重后判定
   （精确版本行与区间版本行分开处理），判定结果按同一元组键带回 SQL 完成筛选；
   版本判定仍然只走 `version.Match`。
4. 为 20 条结果回表几万行漏洞记录取宽列。改为两段式取数：主查询只取排序窄列，
   再按主键补当前页几十行的宽列。

**配套两个覆盖索引**（迁移 `0006_search_covering_indexes`）：`affected_products
(product, vendor, vulnerability_id)` 与 `vulnerabilities (id) INCLUDE (cvss_v3_score,
published_at, primary_id, status)`。**缺一不可**：只有前者 P95=468ms，只有后者 P95=750ms，
缺两个 P95=833ms，两个都有 P95=281ms。

**改造后**：**P50=42ms P95=281ms MAX=356ms**，达标。设计文档 §11 已补实现口径，
§15.2 补 R15（这两个索引是硬依赖，后续改表结构必须同步迁移 0006）。

---

## Global Constraints

- 模块路径固定为 `github.com/diting/diting`。
- Go 工具链在仓库内：`.toolchain/go`，每个 shell 先 `source .toolchain/env.sh`（提供 `PATH`、`GOPATH`、`GOMODCACHE`、`GOCACHE`）。Go 版本 1.27.4 linux/arm64。
- 数据库：使用项目自有**远程实例** `127.0.0.1:5436/diting`（账号 `diting`，口令见仓库本地 `.env`，不提交）。PostgreSQL 18.3。**不使用任何容器**：仓库不再提供 `deploy/docker-compose.yml`，也不得自行启动容器或本地数据库服务。
- 远程账号权限：`diting` **无 CREATEDB、无 superuser**；`pg_trgm` 是 trusted 扩展、已批准装到 `public`；`vector` 扩展该账号装不了，由用户在 M2 之前手动安装。
- 集成测试一律用 `internal/testsupport` 在应用库 `diting` 内用**独立 schema** 隔离（`diting_test_<pid>_<unixnano>`），连接池 `search_path` 设为 `<schema>, public`；测试结束 `DROP SCHEMA ... CASCADE`。不得在 `public` schema 建表，也不得执行 `diting migrate`（应用表等迁移全部写完后再一次性建）。
- **已知风险**：`search_path` 含 `public`，测试代码里拼错的表名会静默落到 `public` 的真实表上。测试代码一律使用不带 schema 前缀的表名，禁止硬编码 `public.` 前缀，禁止使用 `public` 中已存在的表。
- 数据库 DDL 需经用户审核后执行；数据库结构变更必须在 `docs/db/` 目录生成同版本号的升级脚本（格式 `年-月-日-v当前版本号-功能名.sql`），并与 Go 迁移 `internal/store/migrations/*.sql` 保持同步。
- 依赖上限：本计划只允许 `github.com/gin-gonic/gin`、`github.com/jackc/pgx/v5`、`golang.org/x/crypto`、`golang.org/x/mod` 及其传递依赖。**禁止**引入 JWT 库（`golang-jwt/jwt/v5` 已从 PRD 移除）。
- MCP 实现 2026-07-28 规范，**不实现** legacy `initialize` 兼容层（见 spec D3）。
- MCP 认证用独立静态 Bearer Token（DB 管理、SHA-256 哈希），**不签发 JWT**；401 响应必须带 `WWW-Authenticate: Bearer realm="diting", error="invalid_token"`，且**不得**带 `resource_metadata`。
- MCP `_meta` 降级信号键名必须带厂商前缀：`com.diting/enhancement-status`、`com.diting/degraded`、`com.diting/degraded-reason`、`com.diting/transport`；响应 `_meta` 必须含 `io.modelcontextprotocol/serverInfo`。
- 每个任务结束必须 `git commit`；提交信息用中文 `feat:`/`test:`/`fix:` 前缀风格。
- 代码注释与文档用中文；标识符用英文。
- 产品名统一为 **谛听 / DiTing**：中文用"谛听"，英文与标识符用 `DiTing` / `diting`（模块路径 `github.com/diting/diting`、二进制 `bin/diting`、MCP `_meta` 前缀 `com.diting/`、Bearer realm `diting`）。
- 仓库约定（AGENTS.md）：文档与注释用中文；`CHANGELOG.md` 与 `README.md` 必须随功能同步更新（Task 16 首次创建，版本号 v0.1.0）；涉及数据库结构/数据的变更只允许作用在本项目自己的开发库与临时测试库上，且不得擅自改动其它数据库。
- 运行测试前必须加载仓库本地 `.env`：`set -a; . ./.env; set +a`（`DATABASE_URL` 等变量否则不在环境里，集成测试会 `t.Skip` —— **SKIP 不等于通过**，报告里必须区分 PASS 与 SKIP）；`.env` 不在 worktree 里时，从主工作区复制（`cp /home/sorc/workspaces/DiTing/.env .`）。
- 每个任务只做它自己 `Files` 里列出的事，不顺手重构邻居。

---

## Review Focus

以下五类输入/失败模式是 spec 蕴含但没有任务显式覆盖、最可能咬人的地方。每条都必须在**拥有该代码的任务**里补一条测试。

1. **空/空白查询参数**（`software_name` / `keyword` 全空或纯空格）→ 不得 panic、不得 500，应返回参数错误（400）或空结果集。
2. **无法解析的版本号**（`abc`、空串、纯空白、含通配符 `*`/`x` 的串、首段非纯数字的串）→ `version_match = unknown`，**不做版本过滤**（不能把该产品整段排除），不报错。**注意**：规范 semver 预发布（如 `1.2.3-rc1`）**不算无法解析**，按 semver 语义参与比较——spec §6.5 的精度要求优先于本条原措辞里的示例。
3. **同一源记录重复同步** → 幂等，`vulnerability_sources` 不产生重复行，主表不产生重复 `vulnerabilities` 行。
4. **MCP 请求头缺失或不一致**（缺 `Mcp-Method`、`Mcp-Name` 与 body 不符、`MCP-Protocol-Version` 与 body `_meta` 不符）→ 400 + JSON-RPC `-32020` / `-32022`，**不是** 500。
5. **MCP Bearer 令牌无效 / 已吊销 / 已过期** → 统一 401 + `WWW-Authenticate`，响应体与状态码不因"令牌不存在"与"令牌已吊销"而不同（不泄露令牌存在性）。

---

## 附录 A：外部漏洞数据源结构速查（2026-12-04 实测）

供 Task 7/8/9/10 的适配器实现直接对照，避免猜字段。以下均为真实响应抽样（CVE-2024-0001 / GHSA-jfh8-c2jp-5v3q）。

**A.1 cvelistV5 —— CVE 记录本体（`https://cveawg.mitre.org/api/cve/{cveId}`；GitHub 原始文件见 A.1.1）**
- 顶层：`dataType` / `dataVersion` / `cveMetadata` / `containers`。
- `cveMetadata`：`cveId`、`state`（`PUBLISHED` / `REJECTED`）、`datePublished`、`dateUpdated`、`assignerShortName`、`dateReserved`。
- `containers.cna`：`affected` / `descriptions` / `metrics` / `problemTypes` / `references` / `solutions` / `providerMetadata`；`containers.adp[]` 为第三方容器（结构是 cna 的子集）。
- `containers.cna.metrics[]`：形如 `{"cvssV3_1": {"baseScore": 10, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N/...", "version": "3.1"}, "format": "CVSS"}` —— **baseSeverity 是大写**（Task 4 归一化缺陷的实证）；也可能有 `cvssV4_0`（**v4 同样必须写 severity**）。
- `containers.cna.affected[]`：`product`、`vendor`、`platforms`、`defaultStatus`（`affected` / `unaffected`）、`versions[]`（`version` / `lessThan` / `lessThanOrEqual` / `status` / `versionType`；`versionType` 可能是 `custom`；**`version` 里可能带比较前缀**（实测 `">= 8.0.0, < 8.10.2"` 7 例）；**`lessThan` 可能是 `"*"`**（实测 22 例，含义是"无上界"））。
- `containers.cna.descriptions[]`：`lang` / `value` —— **value 是纯文本**（HTML 在 `supportingMedia[].value`）。**2026-12-04 订正**：此前计划误写为 HTML。
- `containers.cna.problemTypes[]`：`descriptions[].description`（形如 `CWE-1188`）。

**A.1.1 cvelistV5 增量清单（`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json`）—— 2026-12-04 实测**
- 真实路径是 **`cves/deltaLog.json`**；`/deltaLog.json` 与 `/deltaLog_prev.json` 实测均 **404** —— **上游不存在"上一周期清单"文件**，差集模型在真实上游不成立。
- 顶层是 **JSON 数组**（实测 3694 个批次），不是 `{deltaLog:{items:…}}`。
- 批次元素：`{"fetchTime":"2026-12-04T08:36:03.580Z","numberOfChanges":19,"new":[…],"updated":[…],"error":[]}`（`error` 实测恒为 `[]`）。
- 条目元素：`{"cveId":"CVE-2026-120376","cveOrgLink":"https://www.cve.org/CVERecord?id=CVE-2026-120376","githubLink":"https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/120xxx/CVE-2026-120376.json","dateUpdated":"2026-12-04T08:28:44.538Z"}` —— **每条都带 `githubLink` 与 `dateUpdated`**（实测 82270 条目中 **0** 条缺 `githubLink`）→ **直接用 `githubLink` 取记录，不要自行拼路径**。
- 记录文件目录规则（仅供交叉校验，**不得据此拼 URL**）：`cves/<年份>/<编号去掉末 3 位>xxx/<CVE-ID>.json` —— `CVE-2026-120376` → `2026/120xxx/`；`CVE-2024-0001` → `2024/0xxx/`。**不是**"年份 + 末 4 位"（按末 4 位拼出来的路径实测全 404）。
- 窗口：实测 `dateUpdated` 最小 `2026-11-04`、最大 `2026-12-04` → **上游只保留约 30 天滚动窗口**，历史 CVE 不在其中。

**A.1.2 cvelistV5 全量归档（GitHub Releases）—— 2026-12-04 实测**
- 每日一个 release（tag 形如 `cve_2026-12-04_0800Z`），两个资产：
  - `YYYY-MM-DD_all_CVEs_at_midnight.zip.zip` —— **全量快照，实测 684.5 MB**（约 35 万条 CVE）；注意文件名是**双 `.zip`**。
  - `YYYY-MM-DD_delta_CVEs_at_0800Z.zip` —— 当日变更包，实测 0.7 MB。
- 资产 URL 形如 `https://github.com/CVEProject/cvelistV5/releases/download/cve_2026-12-04_0800Z/2026-12-04_all_CVEs_at_midnight.zip.zip`；用 `GET /repos/CVEProject/cvelistV5/releases?per_page=1` 可取最新资产的 `browser_download_url` 与 `size`。
- GitHub `git/trees?recursive=1` 实测 **truncated=true**（77310 条目，不完整）→ **不能**用它枚举全量 CVE。
- 结论：**全量回填以 release 归档 zip 为唯一可靠来源**（下载后解压逐条导入），不自行遍历 GitHub 目录。

**A.2 NVD API 2.0（`https://services.nvd.nist.gov/rest/json/cves/2.0`）—— 2026-12-04 实测**
- 顶层：`resultsPerPage` / `startIndex` / `totalResults` / `format` / `version` / `timestamp` / `vulnerabilities[]`；每条 `vulnerabilities[].cve`。实测全库 `totalResults` = **438161**。
- `cve`：`id`、`sourceIdentifier`、`published`、`lastModified`、`vulnStatus`（`Analyzed` / `Modified` / `Awaiting Analysis` / `Rejected`）、`cveTags`、`descriptions[]`、`affected[]`、`metrics`、`weaknesses[]`、`configurations[]`、`references[]`。
- `metrics`：`cvssMetricV31[]` / `cvssMetricV30[]` / `cvssMetricV40[]` / `cvssMetricV2[]`，每项含 `source`（如 `nvd@nist.gov`）、`type`（`Primary` / `Secondary`）、`cvssData{version, vectorString, baseScore, ...}`。
  - **`baseSeverity` 的位置两样**：V30/V31/V40 在 `cvssData.baseSeverity`（**大写**）；**`cvssMetricV2` 的 `baseSeverity` 在 metric 层**（`cvssData` 里没有该字段）→ 两处都要读。
  - 同一 CVE 会有 Primary + Secondary 多条 → 优先 `type=="Primary"` 且 `source` 含 `nvd`。
- `weaknesses[]`：`source` / `type`（`Primary` / `Secondary`）/ `description[].value` —— 值可能是 `CWE-1188`，**也可能是 `NVD-CWE-Other` / `NVD-CWE-noinfo`** → CWE 抽取只接受 `CWE-\d+`。
- `configurations[].nodes[]`：`operator`（`OR` / `AND`）/ `negate` / `cpeMatch[]`；`cpeMatch[]` 实测形态 `{"vulnerable": true, "criteria": "cpe:2.3:a:eric_allman:sendmail:5.58:*:*:*:*:*:*:*", "matchCriteriaId": "1D07F493-..."}` —— **版本可能写在 criteria 的第 5 段**（示例中的 `5.58`），也可能另有 `versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` / `versionEndExcluding` / `version` 独立字段 → 两种都要处理；这是 `range_kind = "cpe"` 的受影响产品来源。
- `affected[]`（实测存在的新字段）：`[{"source": "cve@mitre.org", "affectedData": [{"vendor": "n/a", "product": "n/a", "versions": [{"version": "n/a", "status": "affected"}]}]}]` —— **vendor / product / version 可能是 `"n/a"` 占位** → 必须跳过占位，否则会产出垃圾受影响产品行。
- 分页与限速：`startIndex` / `resultsPerPage`（单页上限 2000，438161 条 → 219 页）；**无 API Key 时官方限速 5 次/30 秒** → 适配器必须限速 + 退避重试（429/503 按 `Retry-After` 或指数退避）。
- **增量过滤的参数名（实测，易错）**：正确是 **`lastModStartDate` / `lastModEndDate`**；写成 `lastModifiedStartDate` / `lastModifiedEndDate` 会得到 **HTTP 404 + 空 body + 响应头 `message: Invalid parameter: lastModifiedEndDate`** → 适配器必须把这种 404 识别为**参数错误并报错**，不得当成"无数据"静默结束。单次查询窗口跨度上限 **120 天**。

**A.3 OSV（`https://api.osv.dev/v1/vulns/{id}` 与批量桶 `https://osv-vulnerabilities.storage.googleapis.com/`）—— 2026-12-04 实测**
- 单条顶层：`id`（`GHSA-xxx`）、`summary`、`details`、`aliases`（含 `CVE-...`）、`related`、`modified`、`published`、`withdrawn`、`references[]`、`affected[]`、`database_specific`、`schema_version`、`severity[]`。
- `severity[]`：`{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/..."}` —— **只有向量串，没有数值分数**；数值分数不可得时 `cvss_v3_score` 留空。
- `database_specific`：`severity`（如 `"CRITICAL"`，**大写**）、`cwe_ids[]`（实测 `["CWE-20","CWE-400","CWE-502","CWE-917"]`）、`github_reviewed`、`github_reviewed_at`、`nvd_published_at`。
- `affected[]`：`package{name, ecosystem, purl}`、`ranges[]`（实测 `type` 取 **`ECOSYSTEM`**（另有 `SEMVER` / `GIT`）、`events[]` 为 `introduced` / `fixed` / `last_affected` / `limit`）、`versions[]`（逐版本列表）、`ecosystem_specific`、`database_specific`。
- 主流生态（用户已确认纳入范围）：`npm`、`PyPI`、`Go`、`Maven`、`Debian`、`Alpine`。
- 受影响产品建模约定：**优先用 `ranges`**（构造 `range_kind=semver` 的 start/end），`ranges` 缺失时才退回 `versions[]` 逐条生成 `version_exact` 记录。
- **批量包（实测可用）**：`https://osv-vulnerabilities.storage.googleapis.com/<生态>/all.zip` 返回 200 `application/zip`；实测大小 —— npm **223.3 MB**、PyPI 38.5 MB、Go 13.2 MB、Maven 10.6 MB、Debian 90.3 MB、Alpine 10.2 MB（六生态合计约 386 MB）。桶根目录 `https://osv-vulnerabilities.storage.googleapis.com/` 返回 XML 列表（实测前缀解析为空，**不要**依赖桶根列表）。

**A.4 CNNVD**（2026-12-04 实测结论：**自动抓取不可行**，见 Task 10）
- `https://www.cnnvd.org.cn/` 是 Vue SPA；所有 `/web/*` 路径返回同一份 985 字节的壳页面，真实接口在 `/cnnvdweb/*` 下。
- 未签名调用返回 `{"code":5111,"success":false,"message":"缺少必要的签名校验参数！"}`（HTTP 200）或 HTTP 401。
- 前端 `app.js` 显示签名流程：`POST /cnnvdweb/tourist/sign`（body `signStr`，头 `X-Appid` / `X-Timestamp`），`calculateGetSign` 用 `t+n+"?"+l+r+i` 拼串；官方 XML 包下载入口 `/homePage/getXmlVulDownloadList`（POST）与 `/homePage/downloadXmlVulPackage`（GET）同属"签名 + 权限"体系。
- 备选 `https://www.cnvd.org.cn/flaw/list.htm` 实测 HTTP 521（站点故障），同样有反爬。
- **用户决策（2026-12-04）：M1 采用"三源先行 + 手工导入"** —— 自动抓取只做 cvelistV5 / NVD / OSV 三源；CNNVD 保留适配器接口与开关（默认关闭），另提供 `diting import cnnvd <目录或文件>` 手工导入通道。

---

## 文件结构（本计划新建/修改的文件一览）

```
go.mod / go.sum                       模块与依赖
Makefile                              build / test / lint / migrate / bench 目标
.env.example                          全部配置项示例（与 spec §13 一致）
.env                                  本地实际配置（不提交，已在 .gitignore 中）
cmd/diting/main.go                   入口：serve / migrate 子命令
internal/config/config.go             配置加载与校验
internal/store/store.go               pgxpool 连接
internal/store/migrate.go             迁移执行器（embed FS + schema_migrations）
internal/testsupport/postgres.go      集成测试的独立 schema 夹具
internal/domain/domain.go             领域模型
internal/domain/ids.go                primary_id 回退链
internal/etl/adapter.go               SourceAdapter / Cursor / Batch
internal/etl/merge.go                 字段冲突合并规则
internal/etl/pipeline.go              抓取→归一化→合并→入库→状态更新
internal/etl/store.go                 幂等 upsert / 重键 / 合并 / 撤回
internal/etl/aliases.go               别名派生 + 种子
internal/etl/seed/aliases.json        人工种子别名
internal/etl/adapters/cvelistv5/      cvelistV5 适配器
internal/etl/adapters/nvd/            NVD API 2.0 适配器
internal/etl/adapters/osv/            OSV 批量包适配器
internal/etl/adapters/cnnvd/          CNNVD XML 适配器
internal/cvss/parse.go              CVSS v3 向量解析与基础分计算
internal/version/match.go             版本匹配语义
internal/search/service.go            纯工程检索
internal/auth/password.go             Argon2id
internal/auth/session.go              会话签发/解析/撤销
internal/auth/ratelimit.go            账号/IP 限流
internal/audit/recorder.go            审计写入
internal/settings/settings.go         系统设置读写 + secret 加密 + 缓存
internal/settings/proxy.go            代理感知的 http.Client 工厂
internal/mcp/jsonrpc.go               JSON-RPC 核心
internal/mcp/transport.go             HTTP 传输层（头校验/状态码）
internal/mcp/tools.go                 tools/list 与 tools/call
internal/mcp/auth.go                  Bearer Token 校验
internal/api/router.go                Gin 路由装配
internal/api/handlers_auth.go         setup / login / logout / me / users
internal/api/handlers_search.go       检索与漏洞详情
internal/api/middleware.go            会话鉴权 / CSRF / admin 校验
internal/store/migrations/0001_auth.sql       扩展 + 认证与审计表
internal/store/migrations/0002_vulnerabilities.sql  漏洞侧表
internal/store/migrations/0003_etl_settings.sql      ETL 状态 / 向量队列 / 设置 / 导出模板
docs/superpowers/plans/               本计划
```

---

### Task 1: 工程底座——模块、配置、Makefile

**Files:**
- Create: `go.mod`, `Makefile`, `.env.example`, `.gitignore` 追加
- Create: `internal/config/config.go`, `internal/config/config_test.go`
- Create: `cmd/diting/main.go`

> 说明：原计划的 `deploy/docker-compose.yml` 已在 Task 2b 删除——项目改用自有远程数据库，不再提供容器编排。

**Interfaces:**
- Consumes: spec §13 配置清单
- Produces:
  ```go
  package config
  type Config struct {
      BindAddr string; PublicOrigin string; LogLevel string
      SessionCookieSecure bool; SessionTTL time.Duration
      WebAuthnRPID string; WebAuthnRPOrigin string; WebAuthnRPName string
      DatabaseURL string; OTPEncryptionKey []byte; SetupToken string
      MCPAllowedOrigins []string
      EmbeddingBaseURL, EmbeddingAPIKey, EmbeddingModel string
      EmbeddingDim int; EmbeddingTimeout time.Duration
      RerankBaseURL, RerankAPIKey, RerankModel string; RerankTimeout time.Duration
      AIProxy string
      ETLSources, ETLOsvEcosystems []string
      ETLSyncInterval time.Duration; ETLNVDAPIKey string
      ETLHTTPTimeout time.Duration; ETLUserAgent string; ETLProxy string
      ETLAVDEnabled bool; ETLAVDCrawlInterval time.Duration
  }
  func LoadFromEnv(getenv func(string) string) (*Config, error)  // 解析 + 校验
  func Load() (*Config, error)                                    // os.Getenv
  func (c *Config) Validate() error
  ```
  `Config.ETLOsvEcosystems` 默认 `[]string{"npm","pypi","go","maven","debian","alpine"}`；`Config.ETLSources` 默认 `[]string{"cvelistv5","nvd","osv"}`（**三源**；CNNVD 走手工导入，见 Task 10 与 D21）；`Config.EmbeddingDim` 默认 1024。

- [ ] **Step 1: 写失败的测试**

`internal/config/config_test.go`：

```go
func TestLoadFromEnv_Defaults(t *testing.T) {
    c, err := LoadFromEnv(func(string) string { return "" })
    // 断言：BIND_ADDR 默认 "127.0.0.1:9191"；ETLSources 三源（cvelistv5/nvd/osv）；
    // ETLOsvEcosystems 六生态；EmbeddingDim == 1024；SessionTTL == 168h
}
func TestLoadFromEnv_MissingDatabaseURL(t *testing.T) {
    _, err := LoadFromEnv(func(string) string { return "" })
    // 断言 err != nil 且错误信息含 "DATABASE_URL"
}
func TestLoadFromEnv_OTPKeyMustBe32Bytes(t *testing.T) {
    _, err := LoadFromEnv(func(k string) string {
        switch k {
        case "DATABASE_URL": return "postgres://x/y"
        case "OTP_ENCRYPTION_KEY": return "short"
        }
        return ""
    })
    // 断言 err != nil 且错误信息含 "OTP_ENCRYPTION_KEY"
}
func TestLoadFromEnv_PublicOriginMustBeAbsoluteURL(t *testing.T) {
    // PUBLIC_ORIGIN="not-a-url" → err != nil，含 "PUBLIC_ORIGIN"
}
func TestLoadFromEnv_Overrides(t *testing.T) {
    // BIND_ADDR=0.0.0.0:8080、ETL_SYNC_INTERVAL=6h、EMBEDDING_DIM=768
    // → 断言解析正确
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/config/`
Expected: FAIL —— `undefined: LoadFromEnv`

- [ ] **Step 3: 实现 `internal/config/config.go`**

要点：只从环境变量读取（系统设置的 DB 覆盖属于 Task 14）；`BIND_ADDR` 默认 `127.0.0.1:9191`；`PUBLIC_ORIGIN` 默认 `http://localhost:9191`；`WEBAUTHN_RP_ID` 默认 `localhost`、`WEBAUTHN_RP_ORIGIN` 默认同 `PUBLIC_ORIGIN`、`WEBAUTHN_RP_NAME` 默认 `谛听`；`SESSION_TTL` 默认 `168h`；`MCP_ALLOWED_ORIGINS` 默认等于 `PUBLIC_ORIGIN`（逗号分隔多值）；`OTL...` 等时长用 `time.ParseDuration`；`OTP_ENCRYPTION_KEY` 支持 64 位 hex 或 32 字节明文，必须恰好 32 字节；校验失败的错误信息必须包含缺失/非法的变量名。

- [ ] **Step 4: 实现 `cmd/diting/main.go` 骨架**

`main()` 目前只支持两个子命令：`serve`（打印将要使用的配置摘要后退出，标注 "not implemented yet"）与 `migrate`（调用 `store.Migrate`，Task 2 补）。参数解析用标准库 `flag`。`serve` 打印时**不得**打印 `OTP_ENCRYPTION_KEY` / `EMBEDDING_API_KEY` / `RERANK_API_KEY` 的值（只打印是否已配置）。

- [ ] **Step 5: 写 `Makefile` / `.env.example` / `.gitignore`**

`Makefile` 目标：`build`（`go build -o bin/diting ./cmd/diting`）、`test`（`go test ./...`）、`lint`（`gofmt -l .` + `go vet ./...`）、`migrate`（`go run ./cmd/diting migrate`）、`bench`（`go test ./internal/search -run TestSearchP95 -bench=. -benchtime=1x`）。`test` 与 `migrate` 在存在 `.env` 时加载它（`set -a; [ ! -f .env ] || . ./.env; set +a; ...`）。

`.env.example` 与 spec §13 的配置清单逐项对应（键名完全一致），每项带注释。`DATABASE_URL` 默认写远程实例地址并把口令留成占位符。

`.gitignore` 追加：`.env`、`bin/`、`dist/`、`web/out/`、`web/.next/`、`web/node_modules/`、`*.log`、`docs/db.txt`。

> 原计划的 `deploy/docker-compose.yml` 已在 Task 2b 删除（改用自有远程数据库，不再提供容器编排）。

- [ ] **Step 6: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/config/ && go build ./... && gofmt -l .`
Expected: 测试 PASS；`gofmt -l` 无输出。

- [ ] **Step 7: 初始化 Go 模块并提交**

Run: `source .toolchain/env.sh && go mod init github.com/diting/diting && go mod tidy && git add -A && git commit -m "feat: 工程底座——模块、配置加载与校验与 Makefile"`
Expected: 提交成功。

---

### Task 2: 数据库连接与迁移执行器 + 迁移 0001（认证与审计表）

**Files:**
- Create: `internal/store/store.go`, `internal/store/migrate.go`, `internal/store/migrate_test.go`
- Create: `internal/testsupport/postgres.go`
- Create: `internal/store/migrations/0001_auth.sql`
- Create: `cmd/diting/main.go`（补 `migrate` 子命令真正实现）

**Interfaces:**
- Consumes: `config.Config.DatabaseURL`；spec §6.1 DDL
- Produces:
  ```go
  package store
  func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error)
  func Migrate(ctx context.Context, pool *pgxpool.Pool) error   // 使用 embed.FS 中的 migrations/*.sql
  ```
  ```go
  package testsupport
  func NewTestDB(t *testing.T) *pgxpool.Pool  // 建独立 schema 并在其中跑迁移，测试结束自动 drop schema
  func RequireVector(t *testing.T)            // vector 扩展缺失时 t.Skip
  ```
  迁移记录表：`schema_migrations(version TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`。

- [ ] **Step 1: 写失败的测试**

`internal/store/migrate_test.go`：

```go
func TestMigrate_CreatesAuthTables(t *testing.T) {
    pool := testsupport.NewTestDB(t)
    if err := Migrate(context.Background(), pool); err != nil { t.Fatal(err) }
    // 断言 information_schema.tables 中存在 users, sessions, auth_challenges,
    // user_passkeys, user_recovery_codes, mcp_tokens, audit_logs, schema_migrations
}
func TestMigrate_Idempotent(t *testing.T) {
    // 连续调用 Migrate 两次不得报错，且 schema_migrations 行数不变
}
func TestMigrate_ChecksumMismatchFails(t *testing.T) {
    // 改写某个已应用版本的 checksum → Migrate 返回错误，错误信息含 "checksum"
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/store/`
Expected: FAIL —— `undefined: testsupport.NewTestDB` / `undefined: Migrate`

- [ ] **Step 3: 实现 `internal/testsupport/postgres.go`**

`NewTestDB` 行为：连接串取环境变量 `DITING_TEST_DATABASE_URL`（其次 `DATABASE_URL`），两者都缺失时测试跳过（不内置任何默认连接串与口令）；若不可连接则 `t.Skip("需要 PostgreSQL")`；**在应用库 diting 内新建独立 schema** `diting_test_<pid>_<unixnano>`（`CREATE SCHEMA`），连接池的 `search_path` 设为 `"<schema>, public"`；在 `public` 幂等安装 `pg_trgm`（trusted 扩展、用户已批准）；`vector` 该账号装不了，需要它的测试先调 `RequireVector(t)`，扩展缺失时 `t.Skip`；`t.Cleanup` 里先关 pool 再 `DROP SCHEMA IF EXISTS <schema> CASCADE`。

**为什么用独立 schema 而不是独立数据库**：远程账号 `diting` 没有 CREATEDB 权限，无法建独立数据库，只能在同一个库里用独立 schema 隔离。扩展装在 `public`（一个库只能装一份），因此 `search_path` 必须含 `public` 才能解析 `vector`/`pg_trgm` 的类型与函数——代价是拼错的表名会静默落到 `public` 的真实表上。**因此测试代码一律使用不带 schema 前缀的表名，禁止硬编码 `public.` 前缀，禁止使用 `public` 中已存在的表。**

**注意**：迁移文件里创建扩展时必须写 `CREATE EXTENSION IF NOT EXISTS <ext> WITH SCHEMA public;`（显式指定 schema），避免扩展被装进 `search_path` 的第一个 schema。

- [ ] **Step 4: 实现 `internal/store/store.go` 与 `internal/store/migrate.go`**

`Open`：pgxpool，连接池默认 `MaxConns = 10`，`ping` 一次确认连通。

`Migrate`：
1. `//go:embed ../../migrations/*.sql` —— 注意 embed 不能用 `..`，因此迁移文件必须放在**可被 embed 的目录内**。**做法**：把 SQL 放在 `internal/store/migrations/*.sql`，并保留 `migrations/` 顶层目录作为**人读副本**不是好方案。**最终决定**：迁移文件只放 `internal/store/migrations/NNNN_*.sql`，仓库顶层不保留 `migrations/` 目录；`Makefile` 的 migrate 目标调用 `go run ./cmd/diting migrate`。
2. 读取全部 `*.sql`，按文件名（`0001_auth.sql` → 版本 `0001_auth`）升序。
3. 对每个未应用版本：单事务执行 → 校验和（SHA-256 of 文件内容）写入 `schema_migrations` → commit。
4. 已应用版本若校验和与记录不符 → 返回错误，错误信息含 `checksum` 与版本名。
5. 整个过程用 `pgxpool` 的 `Acquire`，不要在事务里用 pool（避免死锁）。

- [ ] **Step 5: 写 `internal/store/migrations/0001_auth.sql`**

内容照抄 spec §6.1 的 DDL（`users`、`sessions`、`auth_challenges`、`user_passkeys`、`user_recovery_codes`、`mcp_tokens`、`audit_logs` + 索引），并在文件开头加：

```sql
CREATE EXTENSION IF NOT EXISTS pg_trgm;
-- vector 扩展在 M2 迁移启用，M1 不建
```

`users` 必须包含 `role`、`is_active`、`failed_login_attempts`、`locked_until`、`must_change_password`、`last_login_at`；`audit_logs` 必须包含 `mcp_token_id`、`ip` 与三个索引。

- [ ] **Step 6: 补 `cmd/diting/main.go` 的 `migrate` 子命令**

`migrate`：读配置 → `store.Open` → `store.Migrate` → 打印"已应用 N 个迁移" → 退出码 0；失败打印错误并退出码 1。

- [ ] **Step 7: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/store/ && go run ./cmd/diting migrate && go run ./cmd/diting migrate`
Expected: 测试 PASS；两次 migrate 分别输出"已应用 1 个迁移"与"已应用 0 个迁移"。

- [ ] **Step 8: 提交**

Run: `git add -A && git commit -m "feat: 数据库连接、迁移执行器与认证审计表迁移"`
Expected: 提交成功。

---

### Task 3: 迁移 0002（漏洞侧）与 0003（ETL 状态 / 队列 / 设置 / 导出模板）

**Files:**
- Create: `internal/store/migrations/0002_vulnerabilities.sql`, `internal/store/migrations/0003_etl_settings.sql`
- Modify: `internal/store/migrate_test.go`

**Interfaces:**
- Consumes: spec §6.2 / §6.3 / §6.7 / §6.8 DDL
- Produces: 数据库结构（供 Task 5/12/14 使用）

- [ ] **Step 1: 写失败的测试**

在 `internal/store/migrate_test.go` 追加：

```go
func TestMigrate_CreatesVulnerabilityTables(t *testing.T) {
    // 断言表存在：vulnerabilities, vulnerability_sources, affected_products, product_aliases
    // 断言 vulnerabilities 有列 primary_id(unique), status, is_domestic_only, cvss_v3_score
    // 断言 vulnerability_sources 上存在唯一约束 (source, source_id)
}
func TestMigrate_CreatesEtlAndSettingsTables(t *testing.T) {
    // 断言表存在：sync_state, sync_runs, embedding_jobs, system_settings, export_templates
    // 断言 embedding_jobs 有 UNIQUE(vulnerability_id)
}
func TestMigrate_NoVectorColumnYet(t *testing.T) {
    // 断言 vulnerabilities 没有 embedding 列（M2 才建）
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/store/ -run TestMigrate_CreatesVulnerabilityTables`
Expected: FAIL —— 表不存在

- [ ] **Step 3: 实现两个迁移文件**

`0002_vulnerabilities.sql` 照抄 spec §6.2 的四张表与索引（含 `idx_vuln_text_trgm`、`idx_affected_product_trgm` 等）。

`0003_etl_settings.sql` 照抄 spec §6.3 的 `sync_state`、`sync_runs`、`embedding_jobs`，spec §6.7 的 `export_templates`，spec §6.8 的 `system_settings`。

**不要**建 `embedding` / `embedding_model` / `embedded_at` 三列（M2 才建）。

- [ ] **Step 4: 把 0002/0003 的 DDL 同步进 `docs/db/` 升级脚本**

按 AGENTS.md §4 的约定，把 `0002_vulnerabilities.sql` 与 `0003_etl_settings.sql` 的 DDL 追加到 `docs/db/26-12-04-v0.1.0-init-schema.sql`（或新建 `docs/db/26-12-04-v0.1.0-*-*.sql`），保持两边一致。建表/建索引写成 `IF NOT EXISTS` 以便重复执行；`schema_migrations` 的记录仍由迁移器维护。

- [ ] **Step 5: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/store/`
Expected: 全部 PASS

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "feat: 漏洞侧与 ETL/设置表迁移"`
Expected: 提交成功。

---

### Task 4: 领域模型、primary_id 回退链与字段冲突合并

**Files:**
- Create: `internal/domain/domain.go`, `internal/domain/ids.go`, `internal/domain/ids_test.go`
- Create: `internal/etl/merge.go`, `internal/etl/merge_test.go`

**Interfaces:**
- Consumes: spec §6.4 归一化与合并规则
- Produces:
  ```go
  package domain
  type Severity string; const (SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityUnknown Severity = "critical","high","medium","low","unknown")
  type Status string;    const (StatusActive, StatusWithdrawn, StatusRejected Status = "active","withdrawn","rejected")
  type Vulnerability struct {
      ID string; PrimaryID string; VulnType string; CWEIDs []string
      Title, Description string; Severity Severity
      CVSSv3Score *float64; CVSSv3Vector string
      CVSSv4Score *float64; CVSSv4Vector string
      PublishedAt, ModifiedAt *time.Time
      IsDomesticOnly bool; Status Status; RefURLs []string
  }
  type AffectedProduct struct {
      Source, Vendor, Product, ProductDisplay, Ecosystem, CPE string
      RangeKind string; VersionStart string; VersionStartExclusive bool
      VersionEnd string; VersionEndInclusive bool; VersionExact string; VersionRangeRaw string
  }
  type SourceRecord struct {
      Source, SourceID string; Raw json.RawMessage
      Vulnerability Vulnerability; Affected []AffectedProduct; Status Status
  }
  func ChoosePrimaryID(candidates []string) string
  ```
  ```go
  package etl
  func MergeVulnerability(sources []domain.SourceRecord) domain.Vulnerability
  func MergeAffected(existing, incoming []domain.AffectedProduct) []domain.AffectedProduct
  ```

- [ ] **Step 1: 写失败的测试**

`internal/domain/ids_test.go`：

```go
func TestChoosePrimaryID_Priority(t *testing.T) {
    // {"GHSA-xxxx","CVE-2024-1234"} → "CVE-2024-1234"
    // {"CNNVD-2024-001","CNVD-2024-002"} → "CNNVD-2024-001"（国内源优先级：CNNVD > CNVD）
    // {"OSV-2024-1"} → "OSV-2024-1"
    // {} → ""
}
func TestChoosePrimaryID_Empty(t *testing.T) { /* []string{} → "" */ }
```

`internal/etl/merge_test.go`：

```go
func TestMergeVulnerability_TitlePriority(t *testing.T) {
    // existing.Title="旧标题"，incoming.Title="" → 结果保留 "旧标题"
    // existing.Title=""，incoming.Title="新标题" → 结果 "新标题"
}
func TestMergeVulnerability_CVSSPrefersNVD(t *testing.T) {
    // 两次合并，NVD 来源的分数胜出；来源顺序由字段 SourcePriority 决定
}
func TestMergeVulnerability_PublishedMinModifiedMax(t *testing.T) {
    // published_at 取最早、modified_at 取最晚
}
func TestMergeVulnerability_KeepsStrongerSeverity(t *testing.T) {
    // severity 取更严重的一个（critical > high > medium > low > unknown）
}
func TestMergeAffected_DedupByRange(t *testing.T) {
    // 相同 (source, vendor, product, version_range_raw) 只保留一条
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/domain/ ./internal/etl/`
Expected: FAIL —— `undefined: ChoosePrimaryID`

- [ ] **Step 3: 实现 `internal/domain`**

`domain.go` 放类型定义；`ids.go` 放 `ChoosePrimaryID`：

```go
func ChoosePrimaryID(candidates []string) string {
    // 分三档：CVE- 前缀 > CNNVD-/CNVD- 前缀 > 其它（按候选出现顺序取第一个非空）
}
```

- [ ] **Step 4: 实现 `internal/etl/merge.go`**

字段冲突规则照抄 spec §6.4：
- 标题与描述：按源优先级 `cvelistv5 > nvd > cnnvd > osv > avd` 取第一个非空值。`MergeVulnerability` 接收**同一漏洞的所有来源记录**（`[]domain.SourceRecord`），按上述规则合并。
- CVSS：优先 NVD，缺失用 cvelistV5。
- `published_at` 取最早、`modified_at` 取最晚。
- severity 取更严重者。
- `is_domestic_only`：来源含 cnnvd/cnvd 且无任何 CVE 关联 → true。
- `status`：任一来源为 withdrawn/rejected 则取更"终态"者（rejected > withdrawn > active）。
- `MergeAffected(existing, incoming)` 按 `(source, vendor, product, version_range_raw)` 去重合并；`version_range_raw` 为空时用 `version_start|version_end|version_exact` 拼一个稳定键。

- [ ] **Step 5: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/domain/ ./internal/etl/`
Expected: 全部 PASS

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "feat: 领域模型、primary_id 回退链与字段冲突合并规则"`
Expected: 提交成功。

---

### Task 5: SourceAdapter 接口、ETL 管线、幂等入库与记录生命周期

**Files:**
- Create: `internal/etl/adapter.go`, `internal/etl/pipeline.go`, `internal/etl/store.go`, `internal/etl/pipeline_test.go`
- Create: `internal/store/migrations/0004_vuln_sources_normalized.sql`（新增列，见下方"Task 4 评审衍生的强制约束"）
- Create: `docs/db/2026-12-04-v0.1.0-vuln-sources-normalized.sql`（与 0004 同构的幂等升级脚本）
- Create: `internal/testsupport/postgres.go`（Task 2 已建，本任务复用）

**Interfaces:**
- Consumes: `domain.SourceRecord`（Task 4）、`search` 无关

**Task 4 评审衍生的强制约束（控制器裁决，必须实现）**
1. **无可用主键的记录必须跳过**：`vulnerabilities.primary_id` 是 `NOT NULL UNIQUE`，入库层不得插入空串。当一条记录的 `primary_id` 与 `source_id` **都**为空时，视为无可用主键 → 跳过该记录，计入 `sync_runs.failed` 并写 `last_error`（`empty primary_id`）。当 `primary_id` 为空但 `source_id` 非空时，按强制约束 11 回落用 `source_id` 作为规范 ID。
2. **`version_range_raw` 非空不变量**：由 `domain.MergeAffected` 保证——`VersionRangeRaw` 为空时回填兜底键（`version_start|version_end|version_exact`）。入库层据此直接用 `(vulnerability_id, source, vendor, product, version_range_raw)` 做 `ON CONFLICT DO UPDATE`，与 DB 唯一键同口径，不另造键。
3. **`primary_id` 大小写归一**：`domain.ChoosePrimaryID` 已把 `CVE-`/`CNNVD-`/`CNVD-` 前缀统一大写；入库层必须用归一化后的值做唯一键查询与写入，**禁止**再按原始大小写另建索引或用 `LOWER()` 查询（会与唯一键口径不符）。
4. **每源归一化快照必须落库**（新增迁移 `0004`）：`vulnerability_sources` 目前只有 `raw JSONB`，而重键/合并需要**每个来源的归一化字段**（不是原始 JSON）。`0004` 给 `vulnerability_sources` 增加 `normalized JSONB NOT NULL DEFAULT '{}'` 列，存 `domain.SourceRecord` 的归一化快照（`source`/`source_id`/`vulnerability`/`affected`/`status`）。合并与重键时从该列反序列化回 `domain.SourceRecord`，**不重新解析 raw**。同构幂等脚本同步进 `docs/db/`（首行 `SET search_path = public;`，`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`）。
5. **status 终态双字段**：`domain.SourceRecord.Status` 与 `domain.Vulnerability.Status` 冲突时取终态更强者；入库层再叠加一层——库中已是 `withdrawn`/`rejected` 时，不得被新来的 `active` 改回。
6. **CVSS 同源**：`MergeVulnerability` 输出的 score/vector 来自同一来源（同源内逐字段回退），入库层直接落 `cvss_v3_score`/`cvss_v3_vector`/`cvss_v4_score`/`cvss_v4_vector` 四列。
7. **归一化快照用显式 DTO，不给 `domain.SourceRecord` 加 json tag**：`domain` 结构体演进会破坏历史快照兼容性。在 `internal/etl` 定义显式快照结构（字段固定、带 `version` 字段标识快照格式版本），`vulnerability_sources.normalized` 存该快照的 JSON。
8. **`last_affected` 必须落库**：`affected_products.last_affected` 列已由迁移 `0002_vulnerabilities.sql` 提供（与 `docs/db/2026-12-04-v0.1.0-vulnerabilities.sql` 同构），入库层必须把 `domain.AffectedProduct.LastAffected` 写入该列（spec §6.5：`last_affected` 视为 `<= last` 的含端点上界）。
9. **别名归一化走 `domain.NormalizeAlias`**：`product_aliases.alias_norm` 的唯一键口径要求"lower + 去空白"，落库前必须调用 `domain.NormalizeAlias`，不要另写一套。
10. **规范 ID 归一只有一处**：`domain.NormalizePrimaryID`（去首尾空白 + 只大写 `CVE-`/`CNNVD-`/`CNVD-` 前缀；GHSA/OSV/AVD 视为大小写敏感的不透明 ID）。**查、写、快照三处必须共用它**；只写不查会让小写候选命中不了库里的大写主键 → INSERT 撞唯一约束 → 整条事务回滚、记录丢失。
11. **写入侧规范 ID 只取记录自身的 primary_id**：`newPrimary = domain.NormalizePrimaryID(rec.Vulnerability.PrimaryID)`，**为空时**才回落 `domain.NormalizePrimaryID(rec.SourceID)`。不得把 source_id 与 primary_id 一起喂给 `ChoosePrimaryID`（会让 source_id 抢走规范 ID 位置）。写入侧与查询侧的 primary 通道口径必须完全相同。
    - **回落时必须区分 ID 家族**（防止跨源静默误合并）：若 source_id 属于**全局唯一家族**（`CVE-` / `CNNVD-` / `CNVD-` / `GHSA-` / `OSV-` / `AVD-` 等带已知前缀的编号），可直接回落为规范 ID —— 与其它来源的同名行合并是**正确**行为；若 source_id 是**源内局部编号**（无已知家族前缀，如纯数字短编号），必须**加源命名空间**：`"<source>:<source_id>"`（例如 `osv:12345`），保证跨源不撞唯一键、不静默并成一条不相干的漏洞；同源内的匹配仍由「只匹配同源」的 sourceID 通道承担。
    - 家族判定规则应落在 domain 层（例如 `domain.GlobalIDFamily(id) string`，返回 `"CVE"` / `"GHSA"` / … 或空串表示源内局部 ID），供 ETL 与后续适配器共用，禁止各处各写一套。
12. **INSERT 前按规范 ID 复查**：算出 `newPrimary` 后先按 `primary_id` 精确匹配查一次（**不得**用带 `id<>''` 的查询，uuid 列与空串比较会报 `invalid input syntax for type uuid`），命中则并入该行而非 INSERT —— 这是防止任何口径差异再次撞唯一约束的最后一道闸。
13. **`source_id` 保持来源原样、大小写敏感**：明细表 `vulnerability_sources.source_id` 不做大小写归一，因此同源同漏洞用 `CVE-2024-9001` / `cve-2024-9001` 两种写法入库会产生 **2 行明细**（漏洞行仍是 1 行）—— 属预期行为，评论需写明。
14. **同源判定用 `lower(s.source) = $3`**：写入侧 source 已由 `domain.NormalizeSource` 归一为小写，此处再兜一层，防止历史数据大小写不一致导致同源判定失效。
15. **跨源合并只走 referenced 通道**：direct 的 source_id 通道只匹配**同源**行（避免短 ID 跨源误合并）；跨源合并依赖 RefURLs 解析出的 referenced 候选。source_id 形态与 primary_id 形态矛盾且目标行已存在时，会落成两条独立漏洞行 —— 宁可分开，不得丢数据。
16. **适配器契约：`primary_id` 必须是全局唯一的公开编号**（CVE / CNNVD / CNVD / GHSA / OSV / AVD 及各生态 advisory 编号，如 `GO-` / `PYSEC-` / `RUSTSEC-` / `DSA-` / `ALSA-` / `USN-` / `ELSA-` / `RHSA-` / `SUSE-SU-` / `openSUSE-`）；源内局部编号只能写进 `source_id`，由入库层按家族判定决定是否加源命名空间。
17. **身份键口径**：库内唯一身份键是 `vulnerabilities.primary_id`；`domain.MergeVulnerability` 返回的 `PrimaryID` 只用于合并期选主键，**不得**用于身份决策（向量化、导出、检索去重一律用 `vulnerabilities.primary_id`）。
18. **命名空间形态不是公开编号**：`primary_id` 形如 `<已知来源名>:<编号>` 表示源内局部编号，M3 导出阶段用派生列/只读视图落地 `public_id`（命名空间形态取 NULL），本期不新增列。
- Produces:
  ```go
  package etl
  type Cursor struct { ETag string; LastModified time.Time; Token string; Extra map[string]string }
  type Batch struct { Records []domain.SourceRecord; Next Cursor }
  type Adapter interface {
      Name() string
      Fetch(ctx context.Context, cur Cursor) (Batch, error)
  }
  type Result struct { Fetched, Upserted, Failed int }
  type Pipeline struct { /* 依赖注入 */ }
  func NewPipeline(pool *pgxpool.Pool, adapters []Adapter) *Pipeline
  func (p *Pipeline) Run(ctx context.Context, source string) (Result, error)
  func (p *Pipeline) RunAll(ctx context.Context) (map[string]Result, error)
  ```
  `store.go` 内部：`upsertRecord(ctx, pool, rec)`，实现幂等、重键、合并、撤回。

- [ ] **Step 1: 写失败的测试**

`internal/etl/pipeline_test.go`：

```go
type fakeAdapter struct{ batches []Batch; err error; calls int }
func (f *fakeAdapter) Name() string { return "fake" }
func (f *fakeAdapter) Fetch(ctx context.Context, cur Cursor) (Batch, error) { f.calls++; ... }

func TestPipeline_UpsertsRecord(t *testing.T) {
    pool := testsupport.NewTestDB(t)
    mustMigrate(t, pool)
    p := etl.NewPipeline(pool, []etl.Adapter{&fakeAdapter{batches: []etl.Batch{{Records: []domain.SourceRecord{rec("fake","F-1","CVE-2024-0001")}}}}}})
    r, err := p.Run(ctx, "fake")
    // 断言 r.Fetched==1 && r.Upserted==1
    // 断言 vulnerabilities 有 1 行、primary_id=="CVE-2024-0001"
}

func TestPipeline_Idempotent(t *testing.T) {
    // 同一 adapter 连跑两次 → vulnerabilities 仍 1 行、vulnerability_sources 仍 1 行
    // 断言 r.Upserted 第二次可为 0 或 1（内容未变不更新），但行数不变
}

func TestPipeline_RekeyToCVE(t *testing.T) {
    // 先写 primary_id="GHSA-aaaa"，再写同一漏洞的 CVE 记录
    // 断言最终只有 1 行 vulnerabilities，primary_id=="CVE-2024-0001"
    // 断言两条 vulnerability_sources 都挂在这一行
}

func TestPipeline_MergeTwoRecords(t *testing.T) {
    // 先写 GHSA-aaaa，再写 CVE-2024-0001（不同 source/source_id）
    // 断言最终只有 1 行 vulnerabilities，且 vulnerability_sources 有 2 行
}

func TestPipeline_WithdrawnStatus(t *testing.T) {
    // 写一条 Status=withdrawn → vulnerabilities.status=='withdrawn'
    // 再次以 active 同步 → status 仍为 withdrawn（终态不被覆盖）
}

func TestPipeline_RecordsSyncState(t *testing.T) {
    // 断言 sync_state 有 'fake' 行、sync_runs 有一行 status='ok' 且 fetched/upserted 正确
}

func TestPipeline_AdapterErrorDoesNotBlockOthers(t *testing.T) {
    // 一个 adapter 返回错误，另一个仍成功；RunAll 返回部分结果且不 panic
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/`
Expected: FAIL —— `undefined: NewPipeline`

- [ ] **Step 3: 实现 `internal/etl/adapter.go`**

按 Interfaces 里的类型定义。`Cursor` 必须可 JSON 序列化（存在 `sync_state.cursor` JSONB）。

- [ ] **Step 4: 实现 `internal/etl/store.go`（幂等入库）**

核心流程（单条记录）：
0. **前置校验**：`rec.Vulnerability.PrimaryID == ""` → 直接跳过该条，计入 `failed`，记 `last_error="empty primary_id"`，不写库（见上文强制约束 1）。
1. 用 `vulnerability_sources` 的 `UNIQUE (source, source_id)` 找现有明细行；存在则取其 `vulnerability_id`，并从该行的 `normalized` 列反序列化出历史 `domain.SourceRecord`（不重解析 `raw`）。
2. 计算候选 `primary_id`：本次记录的 `SourceRecord.Vulnerability.PrimaryID` 与该漏洞已有的其它来源的 `primary_id` 候选合并，用 `domain.ChoosePrimaryID` 选（已做大写归一）。
3. 若选出的 `primary_id` 与现有行的 `primary_id` 不同 → **重键**：更新 `vulnerabilities.primary_id`。
4. 若重键后与**另一行**已有同 `primary_id` → **合并**：单事务内把两行的 `vulnerability_sources`、`affected_products`、`embedding_jobs` 改挂到保留行，删除被合并行。
5. 合并字段用 `etl.MergeVulnerability([]domain.SourceRecord{...})`（候选集合 = 历史各源的 `normalized` 快照 + 本次记录）。
6. upsert `vulnerability_sources`（`raw` 存原始 JSONB、`normalized` 存归一化快照、`fetched_at` 更新）。
7. upsert `affected_products`（`ON CONFLICT (vulnerability_id, source, vendor, product, version_range_raw) DO UPDATE`；`version_range_raw` 由 domain 保证非空）。
8. `status` 终态优先：若新记录是 `active` 而库中已是 `withdrawn`/`rejected`，不改回 active。
9. 若漏洞内容发生变化（比较 `modified_at` 或 raw 哈希）→ 向 `embedding_jobs` 插入/更新待办（`ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`）。

`status` 为 `withdrawn`/`rejected` 时同样写入 `vulnerabilities.status`。

- [ ] **Step 5: 实现 `internal/etl/pipeline.go`**

`Run(ctx, source)`：
1. 找名为 source 的 adapter；找不到 → 返回错误。
2. 从 `sync_state` 读游标。
3. **窗口循环**（来源可分窗口时，如 NVD 的 ≤120 天切片）：
   - 循环调用 `adapter.Fetch(ctx, cur)`，**每次返回一个窗口**；
   - 逐条 `upsertRecord`，单条失败只计入 `Result.Failed`，不影响其它记录；
   - **每轮结束立即持久化游标**（`sync_state.cursor` = 本轮 `batch.Next` 的 JSON、
     `records_total` 累加本轮条数、`last_success_at=NOW()`）——
     这样进程中断时不会丢掉已入库窗口的进度；
   - 终止条件（满足其一即停）：`batch.Next.Extra["more"]` 不为真 / `ctx` 取消 / 迭代上限（默认 1000 轮）。
   - **适配器契约（各适配器统一遵守）**：`Next.Extra["more"]=true` 表示还有后续窗口；
     下一窗口起点写进 `Next.Extra["next_start"]`（RFC3339，键名由来源自定）；
     没有后续窗口时 `more` 缺省或为假。适配器**不得**在一次 `Fetch` 里把全部窗口拉完。
4. 汇总写 `sync_runs`（`status='running'` → 完成后 `status='ok'`、`fetched`、`upserted`、`failed`、`finished_at`）。
5. 适配器报错 → 写 `sync_runs.status='failed'` 与 `last_error`，更新 `sync_state.last_status='failed'`，**返回错误但不 panic**；
   已经入库的轮次保留（游标已在每轮结束时持久化）。
6. `RunAll` 逐个源执行，单源失败不影响其它源（收集结果）。

- [ ] **Step 6: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/etl/`
Expected: 全部 PASS

- [ ] **Step 7: 提交**

Run: `git add -A && git commit -m "feat: SourceAdapter、ETL 管线与幂等入库（含重键/合并/撤回）"`
Expected: 提交成功。

---

### Task 6: 版本匹配语义

**Files:**
- Create: `internal/version/match.go`, `internal/version/match_test.go`

**Interfaces:**
- Consumes: spec §6.5
- Produces:
  ```go
  package version
  type Kind string
  const (KindExact Kind = "exact"; KindRange Kind = "range"; KindUnknown Kind = "unknown"; KindNone Kind = "none")
  func Normalize(v string) string                 // trim、去前导 "v"/"V"
  func Compare(a, b string) int                    // 点分段比较：数值段按数值、其余按字典序
  func Match(query string, p domain.AffectedProduct) (Kind, bool)
  // 返回 (kind, matched)。**调用方必须按 kind 分派**：exact/range 保留、none 过滤、unknown 不过滤。
  // matched=false 同时对应 none（明确不命中，应当过滤）与 unknown（无法判定，不得过滤）。
  ```

- [ ] **Step 1: 写失败的测试**

> **已裁定的边界规则（Task 6 评审 2026-12-04，Task 12 必须遵守）**：
> 1. **不可解析优先**：查询版本不可解析 → `KindUnknown`（不过滤），**优先于**「exact 不等 → `KindNone`」；
> 2. **按 Kind 分派，不看 bool**：`Exact`/`Range` 命中；`None` 明确不命中 → **应当过滤掉**；`Unknown` 版本信息不足 → **不得过滤**。
>    （`None` 与 `Unknown` 的 `matched` 都是 false，只看 bool 会把明确不受影响的版本留在结果里。）

`internal/version/match_test.go`（表驱动）：

```go
func TestMatch_Exact(t *testing.T) {
    // p.VersionExact="1.2.3", query="1.2.3" → (KindExact, true)
    // p.VersionExact="1.2.3", query="v1.2.3" → (KindExact, true)
    // p.VersionExact="1.2.3", query="1.2.4" → (KindNone, false)
}
func TestMatch_SemverRange(t *testing.T) {
    // start="1.0.0" end="2.0.0"（end 不含）→ query "1.5.0" 命中、"2.0.0" 不命中、"0.9.0" 不命中
    // version_end_inclusive=true → query "2.0.0" 命中
}
func TestMatch_CPERange(t *testing.T) {
    // range_kind="cpe"、start="1.2"、end="1.10" → "1.9" 命中、"1.10" 不命中（点分段数值比较）
}
func TestMatch_Unknown(t *testing.T) {
    // query="abc" 或 p.RangeKind=="unknown" → (KindUnknown, false)  ← Review Focus 第 2 条
}
func TestNormalize(t *testing.T) {
    // " v1.2.3 " → "1.2.3"；"1.2.3 " → "1.2.3"
}
func TestCompare_PointSegments(t *testing.T) {
    // Compare("1.10","1.9") > 0；Compare("1.2","1.2.1") < 0
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/version/`
Expected: FAIL —— `undefined: Match`

- [ ] **Step 3: 实现 `internal/version/match.go`**

`semver` 区间用 `golang.org/x/mod/semver`：比较前用 `semver.Canonical("v"+v)`；不能 canonical 的（如 `1.2`）退化为点分段比较。`cpe` 区间一律用点分段比较（spec §6.5）。`version_exact` 命中 → `KindExact`。查询版本为空或无法解析 → `KindUnknown, false`。

- [ ] **Step 4: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/version/`
Expected: 全部 PASS

- [ ] **Step 5: 提交**

Run: `git add -A && git commit -m "feat: 版本匹配语义（exact/range/unknown）"`
Expected: 提交成功。

---

### Task 7: cvelistV5 适配器（增量 deltaLog + 全量归档导入）

> **2026-12-04 实测订正（本节整体重写）**：原计划写的三条上游路径（`deltaLog.json` / `deltaLog_prev.json` / `cves/<year>/<4位编号>/`）**在真实上游全部不存在**（404）；真实增量清单是 `cves/deltaLog.json`、顶层是 **JSON 数组**、条目自带 `githubLink`。详见附录 A.1 / A.1.1 / A.1.2。评审 C1 即由此产生。

**Files:**
- Create: `internal/etl/adapters/cvelistv5/adapter.go`, `internal/etl/adapters/cvelistv5/parse.go`, `internal/etl/adapters/cvelistv5/adapter_test.go`
- Create: `internal/etl/adapters/cvelistv5/testdata/deltaLog.json`（**真实形状**：顶层数组，条目含 `githubLink` / `dateUpdated`）、`testdata/cve-2024-0001.json`
- Create: `internal/etl/importer.go`（`ImportStats` + 通用导入通道 + `ImportCVEArchive`）、`internal/etl/importer_test.go`
- Modify: `cmd/diting/main.go`（新增 `diting import cvelistv5 [--archive <路径> | --url <资产地址>]` 子命令）

**Interfaces:**
- Consumes: `etl.Adapter`、`domain.SourceRecord`、`domain.NormalizeVendor`
- Produces:
  ```go
  package cvelistv5
  type Adapter struct { BaseURL string; HTTP *http.Client; UA string; Concurrency int; MaxFailRatio float64 }
  func New(baseURL string, hc *http.Client, ua string) *Adapter
  func (a *Adapter) Name() string { return "cvelistv5" }
  func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error)

  package etl
  type ImportStats struct { Total, Inserted, Updated, Failed int }
  // ImportCVEArchive 把 cvelistV5 全量归档 zip 里的 CVE JSON 逐条写入漏洞库（复用 Task 5 入库管线），并记账到 sync_runs。
  func ImportCVEArchive(ctx context.Context, pool *pgxpool.Pool, r io.Reader) (ImportStats, error)
  ```
  `BaseURL` 默认 `https://raw.githubusercontent.com/CVEProject/cvelistV5/main`；增量清单固定为 `<BaseURL>/cves/deltaLog.json`。

**强制约束（2026-12-04 实测 + 评审 C1/C2/C3、I1~I8，逐条可验证）**
1. 增量清单路径固定 `<BaseURL>/cves/deltaLog.json`；**不得**请求 `deltaLog.json` / `deltaLog_prev.json`（上游不存在，404）。
2. 顶层按 **JSON 数组**解析：`[]deltaBatch{FetchTime, NumberOfChanges, New []deltaEntry, Updated []deltaEntry, Error []any}`；`deltaEntry{CVEID, CVEOrgLink, GitHubLink, DateUpdated}`。**必须有 fixture 契约测试**：fixture 取自真实上游形状，防止再把猜测当规格。
3. 取记录 URL **直接用条目的 `githubLink`**（实测每条都有）；不得自行拼 `cves/<year>/<4位>/` 路径。
4. **水位线语义**：游标 `LastModified` 存已处理条目的最大 `dateUpdated`；选取条件 **`dateUpdated >= cur.LastModified`**（**含等号** —— 同毫秒并列时间戳成片，必须防漏抓）；**零水位线（首次）⇒ 取窗口内全部条目**，禁止"差集"模型（上游没有 prev 文件）。
   - 水位线推进 = 本轮所选条目的 `dateUpdated` 最大值（**不得**抬到 max+ε，抬高等于跳过边界条目）。
   - 重复选取的条目由入库层幂等吸收。
5. **失败隔离（防毒丸死锁）**：单条记录获取失败或解析失败 → **跳过该条**，不中断整批；失败 ID 写入 `Next.Extra["failed_ids"]`（JSON 数组），下轮重试；本轮失败率超阈值（默认 20%，可配）才返回整批错误；跳过条数通过 `Next.Extra["skipped_count"]` 传给入库层记入 `sync_runs.failed`。
6. **HTTP 纪律**：客户端必须设 `Timeout`（默认 60s；`http.DefaultClient` 无超时，禁止直接用）；记录级并发上限（默认 8，可配）；单条失败重试 3 次（指数退避）。
7. **条件请求**：优先 `ETag` + `If-None-Match`；无 ETag 时用 `Last-Modified` + `If-Modified-Since`；**不得**把 GitHub blob SHA 当 `sha256:` 校验值（格式不匹配，兜底形同虚设）。`Next.Extra` 只能**合并**，不得整体覆盖清空（否则失败集合丢失，失败条目永远得不到重试）。
   - **待处理集合的口径（2026-12-04 修订）**：上游清单是**变更记录集合**（滚动 30 天窗口），**不是待办队列**；适配器在一轮内就把本轮选中的条目全部抓取解析完毕。因此"待处理集合" = 本轮**未成功**的条目（`failed_ids` / `failed_entries`），**不含已成功处理的条目**。命中 304 时只重试失败条目，已成功的条目**不得重复下载**（上游清单实测约 10 万条量级，重复下载等于每轮重抓整窗口）。
   - 早期口径用的 `pending_ids` / `pending_entries` 两个游标键**不再写入**，只保留常量用于清理旧游标残留。
8. **CVSS**：`cvssV3_1` > `cvssV3_0` > `cvssV4_0`；**v4 也必须写 severity**（只出 v4 的记录曾整批 severity=unknown）。severity 取 `baseSeverity`，交 domain 归一。
9. **`affected[].defaultStatus` 语义必须落地**：`default=affected` 且 `versions[]` 里没有对应条目 → **仍要产出一条受影响行**（版本未知，`range_kind=unknown`、`version_exact` 留空，`version_range_raw` 由 domain 兜底）；`default=unaffected` → **不产出**受影响行（除非 `versions[]` 里有 `status=affected` 条目）；`defaultStatus` 缺失 → 保守按 unaffected 处理。
10. **`versions[].version` 内的比较前缀必须解析**：形如 `">= 8.0.0, < 8.10.2"`（实测存在）→ 拆成 start/end 与 inclusive 标志；`lessThan="*"`（实测 22 例）→ **无上界**；不得把整串比较表达式原样写进 `version_exact` / `version_range_raw`（会污染 `affected_products` 唯一键）。
11. **vendor 归一**：CNA 与 ADP 写法可能不同（实测 `"Pure Storage"` vs `"purestorage"`）→ 统一走 `domain.NormalizeVendor`，避免同一产品产出多行 affected（唯一键是 `version_range_raw`，vendor 不一致就会多行）。
12. 标题回退：`cna.title` 缺失时回退 ADP 容器 title（实测约 15% 的 cna 无 title）。
13. `descriptions[]` 取 `lang=="en"` 的**纯文本**；HTML 在 `supportingMedia[]`，不要当描述正文。
14. **全量导入通道 `diting import cvelistv5`**：
    - `--archive <路径>`：读取本地 `all_CVEs_at_midnight.zip.zip`（**注意双 `.zip`**）→ 解压 → 逐条 CVE JSON 解析 → 走**同一入库通道**；
    - `--url <release 资产地址>` 或缺省：从 GitHub Releases API 取最新 release 的全量资产（实测 684.5 MB）并下载；
    - 必须**可重入**（重复导入由入库层幂等吸收，行数不变）、可中断（Ctrl-C 后重跑不产生重复行）；
    - 代价（约 685 MB 下载 + 解压约 1.4 GB）必须在 `--help` 与 `docs/etl/cvelistv5.md` 写明；
    - M1 验收只要求命令可用 + 小样本可导入，**不要求**在验收窗口内跑完 35 万条全量。

- [ ] **Step 1: 写失败的测试**

`adapter_test.go`（httptest，零外网）+ `importer_test.go`：

```go
func TestFetch_ReadsRealDeltaLogArrayShape(t *testing.T)   // 顶层数组；断言记录 URL 取自条目 githubLink
func TestFetch_ZeroWatermarkTakesAllEntries(t *testing.T)  // 零水位线取全部（不做差集）
func TestFetch_IncludesEqualWatermarkEntries(t *testing.T) // dateUpdated == 水位线的条目也要取
func TestFetch_SkipsFailedRecordAndContinues(t *testing.T) // 一条 500 → 其余仍返回，失败 ID 进 failed_ids
func TestFetch_RetriesFailedIDsNextRound(t *testing.T)     // 下一轮重试失败 ID
func TestFetch_NotModifiedRetriesOnlyFailedEntries(t *testing.T) // 304 只重试失败条目，已成功条目不重复下载
func TestFetch_NotModifiedWithoutFailuresIsNoop(t *testing.T)   // 304 且无失败 → 空操作，不动水位线
func TestFetch_AppliesCVSSV4Severity(t *testing.T)         // 只有 cvssV4_0 → severity 非 unknown
func TestParse_DefaultStatusAffectedWithoutVersions(t *testing.T)
func TestParse_DefaultStatusUnaffectedNoRow(t *testing.T)
func TestParse_VersionComparisonPrefix(t *testing.T)       // ">= 8.0.0, < 8.10.2"
func TestParse_LessThanStarMeansNoUpperBound(t *testing.T) // lessThan="*"
func TestParse_VendorNormalizedAcrossCNAAndADP(t *testing.T)
func TestParse_DescriptionIsPlainText(t *testing.T)
func TestImport_ArchiveIsIdempotent(t *testing.T)           // 同一 zip 导入两次 → 行数不变
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/adapters/cvelistv5/ ./internal/etl/`
Expected: FAIL —— 包不存在

- [ ] **Step 3: 实现适配器**

按上面 14 条强制约束实现：`Fetch` = 取 `cves/deltaLog.json` → 展平 `new` + `updated` → 按 `dateUpdated >= 水位线` 过滤 → 并发取 `githubLink` → 解析 CVE JSON → `domain.SourceRecord`（含 `EnsureVersionRangeRaw`）→ 返回 `etl.Batch`。

- [ ] **Step 4: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/etl/adapters/cvelistv5/ ./internal/etl/ -count=1`
Expected: 全部 PASS、0 SKIP

- [ ] **Step 5: 提交**

Run: `git add -A && git commit -m "feat: cvelistV5 适配器（deltaLog 增量 + 全量归档导入通道）"`
Expected: 提交成功。

---

### Task 8: NVD API 2.0 适配器

**Files:**
- Create: `internal/etl/adapters/nvd/adapter.go`, `internal/etl/adapters/nvd/adapter_test.go`

**Interfaces:**
- Consumes: `etl.Adapter`
- Produces:
  ```go
  package nvd
  type Adapter struct { BaseURL string; HTTP *http.Client; APIKey string; UA string }
  func New(baseURL string, hc *http.Client, apiKey, ua string) *Adapter
  func (a *Adapter) Name() string { return "nvd" }
  func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error)
  ```
  `BaseURL` 默认 `https://services.nvd.nist.gov/rest/json/cves/2.0`；增量用 `lastModStartDate`/`lastModEndDate`，分页用 `startIndex`/`resultsPerPage`（默认 2000）。

**强制约束（2026-12-04 实测 + 附录 A.2 订正，逐条可验证）**
1. **增量参数名必须是 `lastModStartDate` / `lastModEndDate`**。写成 `lastModifiedStartDate` / `lastModifiedEndDate` 会得到 **HTTP 404 + 空 body + 响应头 `message: Invalid parameter: lastModifiedEndDate`** → 适配器必须把这种 404 识别为**参数错误并返回错误**，**不得**当成"无数据"静默结束（静默结束 = 永久漏抓）。
2. 单次查询窗口跨度上限 **120 天** → 首次全量必须**按 ≤120 天切片回溯**（从最早年份起），单窗取不到全量。
   **窗口语义（2026-12-04 控制器裁定）**：**一次 `Fetch` 只返回一个窗口**，不得在适配器内部把 85 个窗口一次性拉完。
   - 还有后续窗口时：`Next.Extra["more"] = true`，并把下一窗口起点写进 `Next.Extra["next_start"]`（RFC3339）；
   - 已到最新时：`Next.Extra["more"]` 缺省或为假；
   - 首次全量的起点取 `cur.Extra["next_start"]` → `cur.LastModified` → 最早可用日期（1999-01-01），逐窗口回溯；
   - 窗口端点重叠无缝隙（下一窗口起点 = 本窗口终点），避免同一条记录落在两窗之间被漏掉；
   - 理由：一次 `Fetch` 塞进 43 万条记录既占内存又不可中断 —— 进程挂掉就丢掉整段进度；
     改成"一窗一轮、管线每轮持久化游标"之后，中断只丢一个窗口的进度。
   - `MaxRecords` 封顶旋钮保留（单窗条数上限，默认 0=不限）；`MaxWindows` 旋钮**删除**（窗口数由管线循环控制）。
3. `vulnerabilities[].cve.affected[]`（实测新字段）`[{source, affectedData:[{vendor, product, versions:[{version, status}]}]}]` —— vendor / product / version 可能是 `"n/a"` 占位 → **必须跳过占位**。
4. `weaknesses[].description[].value` 可能是 `NVD-CWE-Other` / `NVD-CWE-noinfo` → CWE 抽取只接受 `CWE-\d+`。
5. **CVSS 取值位置两样**：`cvssMetricV31` > `cvssMetricV30` > `cvssMetricV40` > `cvssMetricV2`；**`cvssMetricV2` 的 `baseSeverity` 在 metric 层**（`cvssData` 内没有该字段），V30/V31/V40 的在 `cvssData.baseSeverity` → 两处都要读。同一 CVE 有 Primary + Secondary 多条 → 优先 `type=="Primary"` 且 `source` 含 `nvd`。
6. `vulnStatus` ∈ `Analyzed` / `Modified` / `Awaiting Analysis` / `Rejected` → `Rejected` → `rejected`，其余 → `active`（交 `domain.NormalizeStatus`）。
7. `configurations[].nodes[].cpeMatch[]`：**版本可能写在 criteria 第 5 段**（实测 `cpe:2.3:a:eric_allman:sendmail:5.58:*:...`），也可能有 `versionStartIncluding` / `versionStartExcluding` / `versionEndIncluding` / `versionEndExcluding` / `version` 独立字段 → 两种都要处理；`vulnerable==false` 跳过；节点 `negate==true` 表示排除语义。
8. **限速与退避**：无 API Key 时官方限速 **5 次/30 秒** → 适配器必须限速（默认 5 次/30 秒，可配）+ 对 429/503 按 `Retry-After` 或指数退避重试；HTTP 客户端必须设 `Timeout`（默认 60s）与 UA。
9. 单页内某条记录解析失败 → **跳过该条**并计入 `Next.Extra["failed_ids"]` / `Next.Extra["skipped_count"]`，不得中断整页。

- [ ] **Step 1: 写失败的测试**

```go
func TestFetch_Paginates(t *testing.T) {
    // httptest.Server 第一次返回 totalResults=3、results 2 条且 startIndex=0
    // 第二次（startIndex=2）返回 1 条 → 断言共 3 条记录
}
func TestFetch_UsesAPIKeyAndUserAgent(t *testing.T) {
    // 断言请求头含 apiKey 与 UA
}
func TestFetch_ParsesCVSSAndCPE(t *testing.T) {
    // 断言 CVSSv3Score、Severity、Affected 的 vendor/product/cpe 与版本区间
}
func TestFetch_UsesCursorWindow(t *testing.T) {
    // cursor.LastModified 非零 → 断言请求参数含 lastModStartDate
}
func TestFetch_UnknownDateParamsReturnError(t *testing.T) {
    // 上游返回 404 + 响应头 message 含 "Invalid parameter" → 适配器必须报错，不得静默返回空批
}
func TestFetch_SkipsNAPlaceholderAffected(t *testing.T) {
    // affected[].affectedData[].vendor=="n/a" → 不产出受影响产品行
}
func TestFetch_CWEOnlyAcceptsNumeric(t *testing.T) {
    // weaknesses description 值为 "NVD-CWE-Other" → 不进 CWE 列表
}
func TestFetch_ReadsV2BaseSeverityFromMetricLevel(t *testing.T) {
    // 只有 cvssMetricV2 → severity 仍能从 metric 层取到
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/adapters/nvd/`
Expected: FAIL

- [ ] **Step 3: 实现适配器**

分页循环直到取满 `totalResults`；每条 `vulnerabilities[].cve` 解析 `id`、`published`、`lastModified`、`descriptions`（选 `lang=="en"`）、`metrics.cvssMetricV31`（取第一个有 `baseScore` 的）、`configurations[].nodes[].cpeMatch[]`（含 `criteria` 与 `versionStartIncluding/versionStartExcluding/versionEndIncluding/versionEndExcluding`）→ `range_kind="cpe"`、`cpe=criteria`。

- [ ] **Step 4: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/etl/adapters/nvd/`
Expected: 全部 PASS

- [ ] **Step 5: 提交**

Run: `git add -A && git commit -m "feat: NVD API 2.0 适配器（分页、API Key、CPE 区间）"`
Expected: 提交成功。

---

### Task 9: OSV 批量包适配器

**Files:**
- Create: `internal/etl/adapters/osv/adapter.go`, `internal/etl/adapters/osv/adapter_test.go`

**Interfaces:**
- Consumes: `etl.Adapter`
- Produces:
  ```go
  package osv
  type Adapter struct { BucketURL string; HTTP *http.Client; Ecosystems []string; UA string }
  func New(bucketURL string, hc *http.Client, ecosystems []string, ua string) *Adapter
  func (a *Adapter) Name() string { return "osv" }
  func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error)
  ```
  `BucketURL` 默认 `https://storage.googleapis.com/osv-vulnerabilities`；每个生态取 `<BucketURL>/<ecosystem>/all.zip`；`Ecosystems` 来自 `ETL_OSV_ECOSYSTEMS`（默认六生态）。

**强制约束（2026-12-04 实测 + 附录 A.3 订正）**
1. **生态包 URL 实测可用**：`https://storage.googleapis.com/osv-vulnerabilities/<生态>/all.zip` 与 `https://osv-vulnerabilities.storage.googleapis.com/<生态>/all.zip` 两种写法都返回 200 `application/zip`；实测大小 npm 223.3 MB / PyPI 38.5 MB / Go 13.2 MB / Maven 10.6 MB / Debian 90.3 MB / Alpine 10.2 MB（六生态合计约 386 MB）。**不要**依赖桶根目录列表（实测返回 XML 且前缀解析为空）。
2. **批量包是全量快照，没有增量接口** → 用 `ETag` + `If-None-Match`（无 ETag 则 `Last-Modified` + `If-Modified-Since`）做 304 短路：命中 304 时返回空批次并保留 `Cursor.Token`（ETag）；`Next.Extra` 只合并不清空。
3. **身份口径**：`id`（如 `GHSA-jfh8-c2jp-5v3q`）→ `SourceID`；`primary_id` 取 **首个 CVE 别名**（`aliases` 里形如 `CVE-…` 的项，规范化后写 `domain.NormalizePrimaryID`），**没有 CVE 别名时才回落用自身 id**（GHSA-/OSV-/生态编号本身也是全局唯一公开编号，符合"适配器契约"）。其余别名转成参考链接（如 `https://nvd.nist.gov/vuln/detail/<CVE>`）写进 `RefURLs`，供 ETL 的 referenced 通道做跨源合并。
4. **severity**：优先 `database_specific.severity`（**大写**，经 `domain.NormalizeSeverity`）；`severity[]` 只有**向量串没有数值分数** → 用 `internal/cvss` 的向量计算器补出 base score 与向量串（`severity[].type` 为 `CVSS_V3`/`CVSS_V4`）。
   - **`internal/cvss` 只实现 CVSS v3.x 的 base score 计算**（AV/AC/PR/UI/S/C/I/A 的标准公式 + roundup1）。
   - **`CVSS_V4` 向量串只保留原串，不计算分数**（v4 的 base score 由机器学习模型给出，无标准闭式公式）→ v4 记录的分数留空、severity 由 `database_specific.severity` 决定；两者都没有时 severity 为 `unknown`。
   - 向量串里的 `Temporal`/`Environmental` 指标组不参与 base score（只取 Base 组的 8 个指标）；缺 Base 组必需指标 → 解析失败，该向量不产出分数（不得臆造 0 分）。
5. **评级映射（按 CVSS v3 分数区间，原计划映射有误，2026-12-04 订正）**：0.0 → `unknown`（domain 无 none 档）、0.1–3.9 → `low`、4.0–6.9 → `medium`、7.0–8.9 → `high`、9.0–10.0 → `critical`。**不得**把 0.0 映射成 `low`。
6. **ranges 语义**：实测 `ranges[].type` 为 **`ECOSYSTEM`**（另有 `SEMVER` / `GIT`）→ `ECOSYSTEM` 与 `SEMVER` 映射为 `range_kind="semver"`（events 的 `introduced`/`fixed`/`last_affected` → `version_start`/`version_end`/`last_affected`）；**`GIT` 区间不做版本过滤**（`range_kind="unknown"`）。`ranges` 缺失时才用 `versions[]` 逐条生成 `version_exact`。
7. **状态**：`withdrawn` 非空 → `status="withdrawn"`；否则 `active`（交 `domain.NormalizeStatus`）。
8. **CWE**：只取 `database_specific.cwe_ids[]`（形如 `CWE-20`），不解析 `details` 正文。
9. **HTTP 纪律**：客户端必须设 `Timeout`（默认 60s）与 UA；单生态下载/解析失败 → **跳过该生态**并计入 `Next.Extra["failed_ids"]`/`["skipped_count"]`，不得中断其它生态；zip 内单条 JSON 解析失败 → 跳过该条。
10. **产品归一**：`package.name` → product（经 `domain.NormalizeProduct`）、`package.ecosystem` → `Ecosystem`；vendor 无来源 → 留空字符串（**不得**写 NULL，唯一键含 vendor）。

- [ ] **Step 1: 写失败的测试**

```go
func TestFetch_ReadsZipEntries(t *testing.T) {
    // httptest.Server 返回一个内存构造的 zip，内含两个 OSV JSON
    // 断言两条记录、SourceID 分别为两个 OSV id
}
func TestFetch_ParsesAliasesAndAffected(t *testing.T) {
    // OSV JSON: aliases 含 CVE-2024-0001 → 断言 PrimaryID=="CVE-2024-0001"
    // affected[].ranges[].events（introduced/fixed）→ 断言受影响产品区间
}
func TestFetch_MultipleEcosystems(t *testing.T) {
    // 两个生态各一个 zip → 断言请求了两次且记录合计 2 条
}
func TestFetch_SkipsEmptyEcosystem(t *testing.T) {
    // 某生态 404 → 跳过该生态，不影响其它生态
}
func TestFetch_PrimaryIDPrefersCVEAlias(t *testing.T) {
    // aliases 含 CVE-2024-0001 → primary_id 归一为 CVE-2024-0001；无别名时回落自身 id
}
func TestFetch_ETagNotModifiedReturnsEmpty(t *testing.T) {
    // 304 → 空批次且 Cursor.Token 保留
}
func TestParseOSV_RangesTypeEcosystem(t *testing.T) {
    // ranges[].type=="ECOSYSTEM" → range_kind="semver"；type=="GIT" → range_kind="unknown"
}
func TestParseV3Vector_SeverityBands(t *testing.T) {
    // 0.0→unknown、0.1→low、4.0→medium、7.0→high、9.8→critical
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/adapters/osv/`
Expected: FAIL

- [ ] **Step 3: 实现适配器**

用 `archive/zip` 读取；每个 entry 是 `{"id","aliases","affected":[{"package":{"ecosystem","name"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.3"}]}],"versions":["1.0.0"]}],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/..."}],"published","modified","summary","details","references":[{"url"}]}`。

映射：`id` → SourceID；`aliases` 里的 CVE 参与 `primary_id` 回退；`affected[].package.name` → product，`ecosystem` → ecosystem；`ranges` 的 events 构造 `version_start/version_end/range_kind="semver"`；`versions[]` → `version_exact`（每个版本一条受影响产品）；`severity[].score` 是向量串，需实现 CVSS 向量解析出 baseScore——**做法**：实现一个最小 CVSS v3 向量计算器（`internal/cvss`），基数为 0 的项不参与。

- [ ] **Step 4: 实现 `internal/cvss/parse.go` + 测试**

`func ParseV3Vector(vector string) (score float64, severity string, err error)`：解析 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`，按标准公式计算 base score，并按**分数区间**映射 severity（0.0 → `unknown`、0.1–3.9 → `low`、4.0–6.9 → `medium`、7.0–8.9 → `high`、9.0–10.0 → `critical`；**0.0 不是 low** —— 2026-12-04 订正原计划的错误映射）。测试至少覆盖：全 HIGH 的经典向量 → 9.8 且 severity `critical`；`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` → 0.0 且 severity `unknown`；4.0 → `medium`；0.1 → `low`。

- [ ] **Step 5: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/cvss/ ./internal/etl/adapters/osv/`
Expected: 全部 PASS

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "feat: OSV 批量包适配器与 CVSS v3 向量解析"`
Expected: 提交成功。

---

### Task 10: CNNVD 手工导入通道（解析器 + 导入命令 + 结论文档）

> **决策（2026-12-04，用户确认）**：CNNVD 站点的数据接口要求前端签名（`POST /cnnvdweb/tourist/sign` + `X-Appid` / `X-Timestamp` 头），官方 XML 包下载入口同样在签名 + 权限体系内，**不做逆向抓取**。M1 的自动同步源为 **cvelistV5 + NVD + OSV 三源**；CNNVD 以「**管理员手工导入官方 XML 包**」的方式接入，适配器接口保留但默认关闭。

**Files:**
- Create: `internal/etl/adapters/cnnvd/parse.go`, `internal/etl/adapters/cnnvd/parse_test.go`
- Modify: `internal/etl/importer.go`（**Task 7 已建**：`ImportStats` + 导入通道；本任务在其上新增 `ImportXML`）、`internal/etl/importer_test.go`
- Modify: `cmd/diting/main.go`（新增 `import cnnvd <file|dir>` 子命令）
- Create: `docs/etl/cnnvd.md`

**Interfaces:**
- Consumes: `etl` Task 5 的入库管线（upsert / 合并 / `sync_runs` 记账）、`domain.SourceRecord`
- Produces:
  ```go
  package cnnvd
  // ParseXML 流式解析 CNNVD 官方 XML 包，返回归一化前的 SourceRecord 列表。
  func ParseXML(r io.Reader) ([]domain.SourceRecord, error)

  package etl
  type ImportStats struct { Total, Inserted, Updated, Failed int }
  // ImportXML 把解析结果写入漏洞库（复用 Task 5 的入库管线），并记账到 sync_runs。
  func ImportXML(ctx context.Context, pool *pgxpool.Pool, source string, r io.Reader) (ImportStats, error)
  ```

**强制约束（2026-12-04 补：官方 XML 真实样本尚未取得，解析器必须对键名健壮）**
1. **键名归一匹配**：解析时把元素/属性名归一为「小写 + 去掉所有非字母数字字符」后匹配（`cve-id` / `cveId` / `CVE_ID` / `cveid` 等价），**不得**硬编码单一官方写法。
2. **每字段给候选名集合**：编号（`cveid`/`cve-id`/`id`/`vulnid`/`vulnerabilityid`）、标题（`title`/`vulnname`/`name`）、危害等级（`haseval`/`level`/`severity`/`cvsslevel`）、CVSS 分（`cvssscore`/`score`/`base_score`）、CVE 关联（`cveid`/`cve`/`cveids`）、受影响产品（`productname`/`product`/`software`/`affectedproduct`）、版本（`version`/`versions`）等；**多候选取第一个非空**。
3. **未知元素/属性一律忽略**，不得报错；**缺少关键字段（编号）的条目跳过并计入失败数**（不得产生空 `primary_id` 的记录）。
4. **危害等级映射**：中文等级（`严重`/`高危`/`中危`/`低危`）与英文（`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`）都要能映射到 domain 的 `critical/high/medium/low/unknown`。
5. **XML 样本标注**：当前测试用**自造最小样本**；用户后续提供真实官方 XML 后，必须把真实样本（脱敏后）替换为 fixture 并重跑测试，**不得**让自造样本成为唯一事实来源；`docs/etl/cnnvd.md` 要写明"字段映射基于自造样本推断，真实样本到位后需复核"。

- [ ] **Step 1: 写失败的测试**

```go
func TestParseXML_ParsesRecords(t *testing.T) {
    // 内联一段 CNNVD 风格 XML（自造最小样本，字段名取自官方 XML 的实际命名）
    // 断言：编号 → SourceID="CNNVD-2024-0001"、PrimaryID 前缀 "CNNVD-"、
    //       标题/危害等级/影响产品（产品名 + 版本）落到 SourceRecord，
    //       受影响产品 range_kind="unknown"、version_range_raw 存原文版本串
}
func TestParseXML_IgnoresUnknownElements(t *testing.T) {
    // 元素名不敏感：未知元素不报错、不影响已知字段
}
func TestParseXML_InvalidXML(t *testing.T) {
    // 非法 XML → 返回错误且不 panic
}
func TestImportXML_WritesToDB(t *testing.T) {
    // 用 testsupport.NewTestDB 建隔离 schema，导入一份小样本
    // 断言：vulnerabilities 有对应行、sync_runs 记账、重复导入幂等（行数不增、updated 计数增加）
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/...`
Expected: FAIL（`undefined: ParseXML` / `undefined: ImportXML`）

- [ ] **Step 3: 实现 XML 解析器**

用 `encoding/xml` 流式解码，元素名不敏感（用 `xml:"any"` 收集键值）。字段映射：编号 → `CNNVD-YYYY-NNNN`；标题、危害等级、影响产品列表（产品名 + 版本）→ 受影响产品（`range_kind="unknown"`、`version_range_raw` 存原文版本串，**遵守 Task 4 的 `VersionRangeRaw` 非空不变量**）；无 CVE 关联的记录不生成 CVE 别名。

- [ ] **Step 4: 实现导入管线与 CLI**

- `ImportXML` 复用 Task 5 的归一化 / 合并 / upsert 管线；`source` 固定为 `cnnvd`；每条记录失败计入 `sync_runs.failed`，不中断整批（除非整体 XML 解析失败）。
- CLI：`diting import cnnvd <file|dir>` —— `<dir>` 时按目录内 `*.xml` 逐个导入；输出统计（总数/新增/更新/失败）；不触发定时调度，不受 `etl.avd_enabled` 影响，但受 `ETL_ENABLED`（或等价总开关）约束。
- **不实现** `cnnvd.Adapter.Fetch`（不做 HTTP 抓取）；若 `etl.Adapter` 接口要求实现，提供一个返回 `ErrNotSupported` 的桩，并在 `docs/etl/cnnvd.md` 说明原因。

- [ ] **Step 5: 写 `docs/etl/cnnvd.md`**

内容必须包含（这是 PRD 要求的 M1 调研任务）：
- **实测结论**：站点为 SPA、接口在 `/cnnvdweb/*`、需要前端签名参数（`/cnnvdweb/tourist/sign` + `X-Appid` / `X-Timestamp`）、未签名返回 `5111 缺少必要的签名校验参数！`；XML 包下载入口 `/homePage/getXmlVulDownloadList` 同属签名 + 权限体系；**结论：不做逆向自动抓取**。
- **获取方式**：管理员从官方渠道获取年度 XML 包（人工申请 / 官网下载），本地存放路径与命名约定。
- **导入操作手册**：`diting import cnnvd <file|dir>` 用法、统计含义、失败排查。
- **字段映射表**（源字段 → 谛听字段）。
- **CNVD 备选评估**：`https://www.cnvd.org.cn/flaw/list.htm` 实测 HTTP 521（站点故障）且同样有反爬，暂不采用。

- [ ] **Step 6: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/etl/...`
Expected: 全部 PASS

- [ ] **Step 7: 提交**

Run: `git add -A && git commit -m "feat: CNNVD 手工导入通道、XML 解析器与数据获取前置条件结论文档"`
Expected: 提交成功。

---

### Task 11: 别名映射（派生 + 人工种子）

**Files:**
- Create: `internal/etl/aliases.go`, `internal/etl/aliases_test.go`
- Create: `internal/etl/seed/aliases.json`

**Interfaces:**
- Consumes: `domain.AffectedProduct`
- Produces:
  ```go
  package etl
  type Alias struct { AliasNorm, Vendor, Product, AliasDisplay, Source string }
  // 归一化口径统一走 domain.NormalizeAlias（lower + 去全部空白与分隔符，保留 '+' 与 '#'），
  // 本包**不另写一套**（Task 5 强制约束 9 已要求落库走 domain.NormalizeAlias）。
  func DeriveAliases(products []domain.AffectedProduct) []Alias
  func LoadSeedAliases(fsys fs.FS, path string) ([]Alias, error)
  ```
  `Source` 取值：`seed` | `curated` | `derived_cpe` | `derived_domestic`。

**强制约束（2026-12-04 补）**
1. **归一化只有一处**：一律调用 `domain.NormalizeAlias`，**禁止**在 `internal/etl` 再定义同名函数或另写口径（两套口径会让 `product_aliases.alias_norm` 唯一键与实际落库值不一致）。
2. **归一后为空的别名必须跳过**（`domain.NormalizeAlias("")` / 纯符号输入 → 空串 → 不产生 Alias 行）。
3. **种子文件与派生别名都要走同一归一**；`AliasNorm` 落库前再过一次 `domain.NormalizeAlias`，`Vendor`/`Product` 走 `domain.NormalizeVendor` / `domain.NormalizeProduct`。
4. 种子 JSON 的字段名保持示例里的 `alias` / `vendor` / `product`，`LoadSeedAliases` 负责映射到 `Alias` 结构并归一。

- [ ] **Step 1: 写失败的测试**

```go
func TestNormalizeAlias_DelegatesToDomain(t *testing.T) {
    // "Node.js" → "nodejs"；"Open SSL" → "openssl"；"  Django  " → "django"
    // 断言 etl 侧结果与 domain.NormalizeAlias 完全一致（含 "C++" 保留 '+'、纯符号回落空串）
}
func TestDeriveAliases_FromProducts(t *testing.T) {
    // product="nginx" vendor="f5" → AliasNorm "nginx"、Source "derived_cpe"
    // product="WordPress"（国内源）→ Source "derived_domestic"
}
func TestLoadSeedAliases(t *testing.T) {
    // 从 testdata 读取，断言至少包含 ("nodejs"→"node") 这类映射
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/etl/ -run TestNormalizeAlias`
Expected: FAIL

- [ ] **Step 3: 实现 `internal/etl/aliases.go` 与种子文件**

种子 `internal/etl/seed/aliases.json` 用 JSON 数组，至少包含这些常见映射（vendor/product 用归一化小写）：

```json
[
  {"alias":"nodejs","vendor":"nodejs","product":"node"},
  {"alias":"node","vendor":"nodejs","product":"node"},
  {"alias":"openssl","vendor":"openssl","product":"openssl"},
  {"alias":"nginx","vendor":"f5","product":"nginx"},
  {"alias":"apache","vendor":"apache","product":"httpd"},
  {"alias":"django","vendor":"django","product":"django"},
  {"alias":"flask","vendor":"pallets","product":"flask"},
  {"alias":"requests","vendor":"psf","product":"requests"},
  {"alias":"laravel","vendor":"laravel","product":"laravel"},
  {"alias":"spring","vendor":"vmware","product":"spring_framework"},
  {"alias":"springboot","vendor":"vmware","product":"spring_boot"},
  {"alias":"tomcat","vendor":"apache","product":"tomcat"},
  {"alias":"mysql","vendor":"oracle","product":"mysql"},
  {"alias":"postgres","vendor":"postgresql","product":"postgresql"},
  {"alias":"redis","vendor":"redis","product":"redis"},
  {"alias":"vue","vendor":"vuejs","product":"vue"},
  {"alias":"react","vendor":"facebook","product":"react"}
]
```

- [ ] **Step 4: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/etl/`
Expected: 全部 PASS

- [ ] **Step 5: 提交**

Run: `git add -A && git commit -m "feat: 产品别名归一化、派生与人工种子"`
Expected: 提交成功。

---

### Task 12: 纯工程检索服务

**Files:**
- Create: `internal/search/service.go`, `internal/search/service_test.go`, `internal/search/bench_test.go`
- Modify: `internal/etl/aliases.go`（若需导出 `Lookup` 辅助函数）

**Interfaces:**
- Consumes: `domain`、`version`、`internal/etl` 的别名表
- Produces:
  ```go
  package search
  type Query struct {
      SoftwareName string; Version string; Keyword string
      Sort string; Page, PageSize int; IncludeWithdrawn bool
  }
  type Item struct {
      PrimaryID string; Title string; Severity string
      CVSSV3Score *float64; PublishedAt *time.Time; Status string
      VersionMatch string; SourceIDs []string; Description string
  }
  type Result struct {
      Items []Item; Total int64; Page, PageSize int
      EnhancementStatus string; Degraded bool; DegradedReason string
  }
  type Service struct{}
  func New(pool *pgxpool.Pool) *Service
  func (s *Service) Search(ctx context.Context, q Query) (Result, error)
  func (s *Service) Get(ctx context.Context, id string) (Item, bool, error)
  ```
  排序：`cvss`（默认，`cvss_v3_score DESC NULLS LAST, published_at DESC`）、`published_desc`、`published_asc`、`type`。分页 `page` 默认 1，`page_size` 默认 20、最大 100。

**强制约束（2026-12-04 补，来自 Task 6 复审裁定）**
1. **必须按 `version.Match` 返回的 Kind 分派**：`exact` / `range` → 保留并置 `VersionMatch`；`none` → **过滤掉**该受影响产品行；`unknown` → **保留且不过滤**（宁不过滤不误过滤）。不得用"字符串包含/前缀匹配"另写一套版本判定。
2. **`VersionMatch` 取 Kind 原值**（`"exact"` / `"range"` / `"unknown"`），供前端区分"精确命中 / 区间命中 / 版本不可判定"。
3. **空查询不得 500**：software_name、keyword 均为空（去空白后）→ 返回明确错误（不是 panic，也不是全表扫描）。
4. **别名扩展**：查询词先经别名表扩展为候选产品名集合，再匹配 `affected_products`（vendor + product 两列都用归一化小写比较）。
5. **`withdrawn` / `rejected` 默认排除**，`IncludeWithdrawn=true` 时返回且 `Item.Status` 如实标注。
6. 排序与分页的空值语义：`cvss_v3_score` 为空的排最后；`published_at` 为空的排最后（升序时排最前，见实现注释，需在测试中固化）。
- [ ] **Step 1: 写失败的测试**

`service_test.go`（集成测试，用 testsupport 独立 schema）：

```go
func TestSearch_BySoftwareNameAndVersion(t *testing.T) {
    // 种子数据：nginx 1.0-1.9 受影响、nginx 2.0 不受影响
    // 查 software_name="nginx", version="1.5" → 命中，VersionMatch=="range"
}
func TestSearch_UnknownVersionDoesNotFilter(t *testing.T) {
    // version="abc" → 仍返回该产品记录，VersionMatch=="unknown"   ← Review Focus 第 2 条
}
func TestSearch_EmptyQueryReturnsError(t *testing.T) {
    // software_name 与 keyword 都空 → 返回错误，不得 panic   ← Review Focus 第 1 条
}
func TestSearch_ExcludesWithdrawnByDefault(t *testing.T) {
    // status=withdrawn 的记录默认不返回；IncludeWithdrawn=true 时返回且 Item.Status 标注
}
func TestSearch_SortsByCVSS(t *testing.T) {
    // 三条不同分数 → 顺序按分数降序，分数为空的排最后
}
func TestSearch_Pagination(t *testing.T) {
    // 30 条数据、page_size=10 → page 1/2/3 各 10 条，Total==30
}
func TestGet_ByPrimaryID(t *testing.T) {
    // 存在 → 返回 Item；不存在 → (Item{}, false, nil)
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/search/`
Expected: FAIL —— `undefined: New`

- [ ] **Step 3: 实现 `internal/search/service.go`**

检索流程（照抄 spec §11 结构化检索）：
1. `software_name` 归一化 → 查 `product_aliases`（`alias_norm = $1` 精确，再用 `similarity(alias_norm,$1) > 0.3` trigram）得候选 `(vendor, product)`；未命中则直接对 `affected_products.product` 做 trigram 相似度（阈值 0.3）。
2. 有候选时按 `(vendor, product)` 过滤 `affected_products`，取 `vulnerability_id` 集合。
3. 版本过滤在**应用层**做（因为要区分 exact/range/unknown）：对每个候选漏洞的受影响产品逐条 `version.Match`；`KindNone`（明确不匹配）排除该漏洞；`KindUnknown` 保留并标注 unknown。
4. `keyword` 走 `vulnerabilities` 的 trigram 索引：`similarity((coalesce(title,'')||' '||coalesce(description,'')), $kw) > 0.15`。
5. `status` 过滤：默认 `status='active'`；`IncludeWithdrawn` 时不过滤。
6. 排序 + 分页（SQL 里 `ORDER BY` + `LIMIT/OFFSET`，`Total` 另查一次 `COUNT(*)`）。
7. 结果 `Items` 从 `vulnerabilities` + `vulnerability_sources` 聚合；`SourceIDs` 为该漏洞所有来源 ID。
8. `EnhancementStatus` 固定 `"none"`；`Degraded=false`；`DegradedReason=""`（M2 才引入向量增强）。

**版本过滤必须保证"未知版本不过滤"**：`version.Match` 返回 `(KindUnknown, false)` 时保留该漏洞。

- [ ] **Step 4: 实现 `internal/search/bench_test.go`**

```go
func TestSearchP95(t *testing.T) {
    // 需要环境变量 TIANSHU_BENCH=1 才运行（否则 Skip）
    // 造 1000 条漏洞 + 100 个别名，循环 200 次查询，统计 P95
    // 断言 P95 <= 500ms
}
```

- [ ] **Step 5: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/search/ && TIANSHU_BENCH=1 go test ./internal/search/ -run TestSearchP95 -v`
Expected: 全部 PASS；P95 断言通过（若本机较慢，只允许通过调优查询或索引达成，不得放宽 500ms 阈值）。

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "feat: 纯工程检索服务（别名+trgm+版本区间+排序分页）"`
Expected: 提交成功。

---

### Task 13: 认证基础——密码、会话、限流、setup、用户管理、审计

**Files:**
- Create: `internal/auth/password.go`, `internal/auth/password_test.go`
- Create: `internal/auth/session.go`, `internal/auth/session_test.go`
- Create: `internal/auth/ratelimit.go`, `internal/auth/ratelimit_test.go`
- Create: `internal/audit/recorder.go`, `internal/audit/recorder_test.go`
- Create: `internal/api/middleware.go`, `internal/api/handlers_auth.go`, `internal/api/handlers_users.go`
- Create: `internal/api/api_test.go`
- Modify: `cmd/diting/main.go`（`serve` 子命令装配 router）

**Interfaces:**
- Consumes: `config.Config`、`store` 迁移、`audit`
- Produces:
  ```go
  package auth
  func HashPassword(pw string) (string, error)      // Argon2id, m=64MB, t=3, p=4，编码为 $argon2id$v=19$m=65536,t=3,p=4$<b64salt>$<b64hash>
  func VerifyPassword(encoded, pw string) bool
  type Session struct { ID uuid.UUID; UserID uuid.UUID; AuthLevel string; ExpiresAt time.Time }
  type SessionManager struct{}
  func NewSessionManager(pool *pgxpool.Pool, ttl time.Duration) *SessionManager
  func (m *SessionManager) Create(ctx context.Context, userID uuid.UUID, level, ip, ua string) (string, error)  // 返回明文 cookie token
  func (m *SessionManager) Resolve(ctx context.Context, token string) (*Session, error)
  func (m *SessionManager) Revoke(ctx context.Context, id uuid.UUID) error
  func (m *SessionManager) RevokeAllForUser(ctx context.Context, userID uuid.UUID) error
  ```
  ```go
  package audit
  type Event struct { UserID *uuid.UUID; MCPTokenID *uuid.UUID; Action string; Detail map[string]any; IP string }
  type Recorder struct{}
  func New(pool *pgxpool.Pool) *Recorder
  func (r *Recorder) Write(ctx context.Context, e Event) error
  ```
  ```go
  package api
  func NewRouter(deps Deps) *gin.Engine
  type Deps struct { Pool *pgxpool.Pool; Cfg *config.Config; Sessions *auth.SessionManager; Audit *audit.Recorder }
  ```
  REST 路径（照抄 spec §9）：`POST /api/v1/setup`、`POST /api/v1/auth/login`、`POST /api/v1/auth/logout`、`GET /api/v1/auth/me`、`GET /api/v1/users`、`POST /api/v1/users`、`PATCH /api/v1/users/{id}`。

- [ ] **Step 1: 写失败的测试**

`internal/auth/password_test.go`：

```go
func TestHashPassword_Verify(t *testing.T) {
    h, _ := auth.HashPassword("s3cret")
    // VerifyPassword(h,"s3cret") == true；VerifyPassword(h,"wrong") == false
    // 断言 h 以 "$argon2id$" 开头，且两次 hash 不同（随机 salt）
}
```

`internal/auth/ratelimit_test.go`：账号 5 次失败锁定 15 分钟；IP 维度 1 小时 20 次；成功登录清零。

`internal/audit/recorder_test.go`：写入一条事件 → `audit_logs` 有对应行，`detail` 为 JSONB。

`internal/api/api_test.go`（集成）：

```go
func TestSetupAndLoginFlow(t *testing.T) {
    // POST /api/v1/setup 带正确 bootstrap token → 201，创建 admin
    // 缺 token → 403
    // POST /api/v1/auth/login 正确密码 → 200 + Set-Cookie diting_session
    // GET /api/v1/auth/me 带 cookie → 200 且 username 正确
    // POST /api/v1/auth/logout → 之后 /auth/me → 401
}
func TestLoginRateLimitLocks(t *testing.T) {
    // 连续 5 次错误密码 → 第 6 次即使密码正确也 429/423
}
func TestSetupOnlyOnce(t *testing.T) {
    // 已有用户后再 POST /setup → 409
}
func TestAdminOnlyForUsersAPI(t *testing.T) {
    // 普通用户调 GET /api/v1/users → 403
}
func TestCSRFHeaderRequired(t *testing.T) {
    // 带 cookie 但缺 X-DiTing-Request → 403
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/auth/ ./internal/audit/ ./internal/api/`
Expected: FAIL

- [ ] **Step 3: 实现 `internal/auth/password.go`**

用 `golang.org/x/crypto/argon2`：`time=3, memory=64*1024, threads=4, keyLen=32, saltLen=16`。编码格式 `$argon2id$v=19$m=65536,t=3,p=4$<base64 salt>$<base64 hash>`。`VerifyPassword` 解析失败返回 false。

- [ ] **Step 4: 实现 `internal/auth/session.go` 与 `internal/auth/ratelimit.go`**

会话：明文 token = 32 字节随机（base64url）；库存 `SHA-256(token)` 的 hex；`expires_at = now + TTL`；`Resolve` 查未撤销且未过期行，返回 `Session`。限流：账号维度读 `users.failed_login_attempts` 与 `locked_until`；IP 维度用 `audit_logs` 里 `action='auth.login'` 且 `ip=?` 的失败记录计数（最近 1 小时）。

- [ ] **Step 5: 实现 `internal/audit/recorder.go`**

`Write` 插入 `audit_logs`（`user_id`、`mcp_token_id`、`action`、`detail`、`ip`）。`action` 常量在 `internal/audit` 里定义成常量（`ActionLogin = "auth.login"` 等），至少覆盖 spec §7 列出的全部取值 + `user.password_reset`、`settings.update`、`settings.test`、`etl.record_*`。

- [ ] **Step 6: 实现 `internal/api`**

- `middleware.go`：`SessionMiddleware`（读 `diting_session` cookie → `Resolve` → 注入 `*auth.Session` 与 `*domain/user`）；`RequireAdmin`；`CSRF`（写方法要求 `Origin` 或 `Referer` 等于 `cfg.PublicOrigin`，且带 `X-DiTing-Request: 1`）。
- `handlers_auth.go`：
  - `POST /setup`：仅当 `users` 为空；必须带 `X-Setup-Token` 头或 body 字段 `bootstrap_token`，与 `cfg.SetupToken` 比对（未配置时读环境生成或拒绝）；成功创建首个 admin（role=admin），写审计 `auth.login` 不写，写 `user.create`。
  - `POST /auth/login`：查用户（不存在或密码错 → 统一 401 + 写审计 `auth.login` detail{failed:true}）；成功 → 写 `users.last_login_at`、清零失败计数、创建会话（`auth_level="password"`）、写 cookie `diting_session`（`HttpOnly`、`SameSite=Lax`、`Path=/`、`Secure` 取 `cfg.SessionCookieSecure`、`MaxAge` = TTL）、写审计 `auth.login`。
  - `POST /auth/logout`：撤销当前会话。
  - `GET /auth/me`：返回 `{id, username, display_name, email, role, must_change_password, otp_enabled}`。
- `handlers_users.go`：`GET /users`（admin）、`POST /users`（admin，body `{username, password, display_name, email, role}`，密码强度 ≥8 位）、`PATCH /users/{id}`（admin，可改 `display_name`/`email`/`role`/`is_active`；禁用时撤销其全部会话）。
- 错误体统一 `{"error":{"code":"...","message":"..."}}`。

- [ ] **Step 7: 实现 `cmd/diting/main.go` 的 serve 装配**

`serve`：`config.Load()` → `store.Open` → `store.Migrate` → 构造 `SessionManager`、`audit.Recorder` → `api.NewRouter` → `http.Server{Addr: cfg.BindAddr}` + 优雅退出（SIGINT/SIGTERM）。当前 `/api/v1/vulnerabilities/search` 可返回 501（Task 14 再接）。

- [ ] **Step 8: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/auth/ ./internal/audit/ ./internal/api/ && go build ./...`
Expected: 全部 PASS

- [ ] **Step 9: 提交**

Run: `git add -A && git commit -m "feat: 认证基础——Argon2id 密码、会话、限流、setup 与用户管理"`
Expected: 提交成功。

---

### Task 14: 系统设置服务（secret 加密、缓存、代理客户端工厂）

**Files:**
- Create: `internal/settings/settings.go`, `internal/settings/settings_test.go`
- Create: `internal/settings/proxy.go`, `internal/settings/proxy_test.go`

**Interfaces:**
- Consumes: `system_settings` 表（Task 3）
- Produces:
  ```go
  package settings
  const (
      KeyEmbeddingBaseURL = "embedding.base_url"
      KeyEmbeddingAPIKey  = "embedding.api_key"
      KeyEmbeddingModel   = "embedding.model"
      KeyEmbeddingDim     = "embedding.dim"
      KeyEmbeddingTimeout = "embedding.timeout"
      KeyRerankBaseURL = "rerank.base_url"
      KeyRerankAPIKey  = "rerank.api_key"
      KeyRerankModel   = "rerank.model"
      KeyRerankTimeout = "rerank.timeout"
      KeyAIProxy = "ai.proxy"
      KeyETLSyncInterval = "etl.sync_interval"
      KeyETLUserAgent = "etl.user_agent"
      KeyETLProxy = "etl.proxy"
      KeyETLAVDEnabled = "etl.avd_enabled"
      KeyETLAVDCrawlInterval = "etl.avd_crawl_interval"
  )
  type Service struct{}
  func New(pool *pgxpool.Pool, encKey []byte) *Service
  func (s *Service) Get(ctx context.Context, key string) (any, bool, error)   // 返回值 + 是否存在
  func (s *Service) Set(ctx context.Context, key string, val any, secret bool, by *uuid.UUID) error
  func (s *Service) All(ctx context.Context) (map[string]any, error)            // secret 只回 configured/hint
  func (s *Service) Invalidate()
  func (s *Service) Effective(ctx context.Context, key string, envDefault string) (string, error) // 设置优先，回落环境变量
  ```
  ```go
  package settings
  func NewHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error)
  ```
  `NewHTTPClient` 支持 `http/https/socks5/socks5h` 代理 scheme（`http.Transport.Proxy`），proxyURL 为空返回直连 client；非法 scheme 返回错误。

- [ ] **Step 1: 写失败的测试**

```go
func TestSetGet_SecretEncrypted(t *testing.T) {
    // Set(KeyEmbeddingAPIKey,"sk-abc",secret=true) → 库中 value 不是明文 "sk-abc"
    // Get 返回 "sk-abc"；All 返回 map 里该键为 {"configured":true,"hint":"...abc"}
}
func TestSetGet_PlainValue(t *testing.T) {
    // embedding.model → 库中明文 JSON，Get 返回 "bge-m3"
}
func TestEffective_FallsBackToEnvDefault(t *testing.T) {
    // 无设置 → 返回 envDefault；有设置 → 返回设置值
}
func TestInvalidate_ForcesReread(t *testing.T) {
    // 直接改库后不 Invalidate → Get 仍返回缓存值；Invalidate 后返回新值
}
func TestNewHTTPClient_ProxySchemes(t *testing.T) {
    // "socks5://127.0.0.1:1080" → 无错误；"ftp://x" → 错误；"" → 无错误且直连
}
func TestNewHTTPClient_UsesProxy(t *testing.T) {
    // 起一个 httptest.Server 作为"代理"，断言请求经过它（Transport.Proxy 返回非 nil）
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/settings/`
Expected: FAIL

- [ ] **Step 3: 实现 `internal/settings/settings.go`**

secret 加密用 AES-GCM（复用 `OTP_ENCRYPTION_KEY`，32 字节）；密文存 `{"enc":true,"data":"<base64>"}`。`Set` 写 `updated_by`、`updated_at`，并 `Invalidate()`。缓存：进程内 `map[string]cachedValue` + 30s TTL。

- [ ] **Step 4: 实现 `internal/settings/proxy.go`**

```go
func NewHTTPClient(proxyURL string, timeout time.Duration) (*http.Client, error) {
    tr := http.DefaultTransport.(*http.Transport).Clone()
    if proxyURL != "" {
        u, err := url.Parse(proxyURL)
        if err != nil { return nil, err }
        switch u.Scheme {
        case "http", "https", "socks5", "socks5h":
            tr.Proxy = http.ProxyURL(u)
        default:
            return nil, fmt.Errorf("不支持的代理协议 %q", u.Scheme)
        }
    }
    return &http.Client{Transport: tr, Timeout: timeout}, nil
}
```

- [ ] **Step 5: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/settings/`
Expected: 全部 PASS

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "feat: 系统设置服务（secret 加密、缓存）与代理感知 HTTP 客户端"`
Expected: 提交成功。

---

### Task 15: MCP 服务——JSON-RPC 核心、HTTP 传输、discover、tools、Bearer 认证

**Files:**
- Create: `internal/mcp/jsonrpc.go`, `internal/mcp/jsonrpc_test.go`
- Create: `internal/mcp/transport.go`, `internal/mcp/transport_test.go`
- Create: `internal/mcp/auth.go`, `internal/mcp/auth_test.go`
- Create: `internal/mcp/tools.go`, `internal/mcp/tools_test.go`
- Create: `internal/mcp/meta.go`
- Create: `internal/api/handlers_search.go`（REST 检索，复用 `search.Service`）
- Modify: `cmd/diting/main.go`（挂 `/mcp`）

**Interfaces:**
- Consumes: `search.Service`、`audit.Recorder`、`mcp_tokens` 表
- Produces:
  ```go
  package mcp
  const ProtocolVersion = "2026-07-28"
  type Request struct { JSONRPC string; ID json.RawMessage; Method string; Params json.RawMessage }
  type RPCError struct { Code int; Message string; Data any }
  type Response struct { JSONRPC string; ID json.RawMessage; Result any; Error *RPCError }
  type Deps struct {
      Search *search.Service
      Tokens TokenVerifier
      Audit  AuditSink
      ServerName, ServerVersion string
      AllowedOrigins []string
  }
  type TokenVerifier interface {
      Verify(ctx context.Context, token string) (*TokenInfo, error)   // 错误时返回 ErrInvalidToken
  }
  type TokenInfo struct { ID uuid.UUID; Name string; CreatedBy uuid.UUID }
  // 实现偏离（2026-12-04 记录）：Audit 用 mcp 包内定义的 AuditSink 接口，
  // 而不是直接依赖 *audit.Recorder —— 理由是 mcp 包不依赖审计实现，
  // 便于单测与替换；装配处用适配器把 mcp.AuditEvent 转成 audit.Event。
  type AuditEvent struct { UserID, MCPTokenID *uuid.UUID; Action, Detail, IP string }
  type AuditSink interface { Write(ctx context.Context, ev AuditEvent) error }
  var ErrInvalidToken = errors.New("invalid token")
  func HandleJSONRPC(ctx context.Context, req Request, deps Deps) (*Response, error)
  type Handler struct{ Deps Deps }
  func NewHandler(deps Deps) *Handler
  func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request)
  ```
  错误码常量：`CodeParse=-32700`、`CodeInvalidRequest=-32600`、`CodeMethodNotFound=-32601`、`CodeInvalidParams=-32602`、`CodeInternal=-32603`、`CodeHeaderMismatch=-32020`、`CodeUnsupportedProtocolVersion=-32022`。

- [ ] **Step 1: 写失败的测试**

`internal/mcp/transport_test.go`（表驱动，用 `httptest`）：

```go
func TestServeHTTP_MethodNotAllowed(t *testing.T) {
    // GET /mcp → 405，且响应头 Allow 包含 POST
}
func TestServeHTTP_RequiresMcpMethodHeader(t *testing.T) {
    // POST 缺 Mcp-Method → 400，body error.code == -32600
}
func TestServeHTTP_HeaderMismatch(t *testing.T) {
    // Mcp-Method 头与 body method 不一致 → 400，code == -32020，message 含 "Mcp-Method"  ← Review Focus 第 4 条
}
func TestServeHTTP_NameMismatchOnToolsCall(t *testing.T) {
    // body method=tools/call 但 Mcp-Name 缺失或不等 → 400，code == -32020
}
func TestServeHTTP_ProtocolVersionMismatch(t *testing.T) {
    // 头 MCP-Protocol-Version 与 body _meta.io.modelcontextprotocol/protocolVersion 不一致
    // → 400，code == -32022，data.supported == ["2026-07-28"]
}
func TestServeHTTP_UnsupportedProtocolVersion(t *testing.T) {
    // 版本 "1999-01-01" → 400，code == -32022
}
func TestServeHTTP_UnknownMethodReturns404(t *testing.T) {
    // body method="foo/bar" → HTTP 404，JSON-RPC code == -32601
}
func TestServeHTTP_BadOrigin(t *testing.T) {
    // Origin 头存在且不在白名单 → 403
}
func TestServeHTTP_NotificationReturns202(t *testing.T) {
    // body 无 id（通知） → 202 且无 body
}
func TestServeHTTP_BodyTooLarge(t *testing.T) {
    // 1 MiB+ 的 body → 413
}
func TestServeHTTP_Unauthorized(t *testing.T) {
    // 缺 Authorization → 401，响应头 WWW-Authenticate == `Bearer realm="diting", error="invalid_token"`，且不含 resource_metadata  ← Review Focus 第 5 条
}
```

`internal/mcp/jsonrpc_test.go`：

```go
func TestHandleJSONRPC_Discover(t *testing.T) {
    // result.resultType == "complete"
    // result.supportedVersions == ["2026-07-28"]
    // result.capabilities 含 tools
    // result._meta["io.modelcontextprotocol/serverInfo"].name == "diting"
}
func TestHandleJSONRPC_ToolsList(t *testing.T) {
    // 两个工具：search_vulnerabilities、get_vulnerability
    // 每个工具的 inputSchema 是非 null 的 JSON Schema object
}
func TestHandleJSONRPC_ToolsCall(t *testing.T) {
    // 返回 result.resultType=="complete"、content 含一段 TextContent(JSON)、structuredContent 存在
    // result._meta 含 com.diting/enhancement-status / degraded / degraded-reason / transport
}
func TestHandleJSONRPC_ToolsCallInvalidParams(t *testing.T) {
    // 缺必填参数 → code == -32602
}
func TestHandleJSONRPC_InitializeReturnsUnsupportedVersion(t *testing.T) {
    // method="initialize" → 错误消息里必须写明支持的协议版本 "2026-07-28"（spec 版本兼容要求）
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/mcp/`
Expected: FAIL

- [ ] **Step 3: 实现 `internal/mcp/jsonrpc.go`**

`HandleJSONRPC` 分发：`server/discover`、`tools/list`、`tools/call`；其余方法 → `-32601`（HTTP 层再映射成 404）。所有成功结果都带 `resultType: "complete"` 与 `_meta`（含 `io.modelcontextprotocol/serverInfo` 与 `com.diting/*`）。请求必须带 `_meta` 的 `io.modelcontextprotocol/protocolVersion` 与 `clientCapabilities`，缺失 → `-32602` + HTTP 400。

`tools/call` 的 `structuredContent` 必须符合 `outputSchema`；同时按规范在 `content` 里放一份序列化 JSON 的 TextContent。

- [ ] **Step 4: 实现 `internal/mcp/meta.go`**

```go
func ServerMeta(name, version string) map[string]any   // io.modelcontextprotocol/serverInfo
func EnhancementMeta(status string, degraded bool, reason string) map[string]any
// com.diting/enhancement-status, com.diting/degraded, com.diting/degraded-reason, com.diting/transport="streamable_http/2026-07-28"
```

- [ ] **Step 5: 实现 `internal/mcp/transport.go`**

顺序（**必须**按此顺序，否则状态码不对）：
1. 方法不是 POST → 405 + `Allow: POST`。
2. `Content-Length` 或读取上限超过 1 MiB → 413。
3. 认证：解析 `Authorization: Bearer <token>`；缺失或校验失败 → 401 + `WWW-Authenticate`（不带 `resource_metadata`）。
4. Origin 头存在且不在白名单 → 403。
5. 解析 body 为 JSON；解析失败 → 400 + `-32700`。
6. 校验 `Mcp-Method` 头存在且等于 body 的 `method` → 否则 400 + `-32020`（data 指明哪个头）。
7. `tools/call`/`resources/read`/`prompts/get` 必须有 `Mcp-Name` 头且等于 body 的 `params.name` → 否则 400 + `-32020`。
8. `MCP-Protocol-Version` 头（若存在）必须等于 body `_meta["io.modelcontextprotocol/protocolVersion"]`；不一致 → 400 + `-32022`（`data:{"supported":["2026-07-28"],"requested":...}`）。若 body 版本不受支持 → 同样 400 + `-32022`。
9. 若是通知（无 `id`）→ 202 且无 body。
10. 调 `HandleJSONRPC`；返回 JSON 响应。`resultType` 缺失视为 `"complete"`。

**注意**：`Mcp-Method`/`Mcp-Name` 的值比较需容忍 `=?base64?...?=` 哨兵形式（先按规范解码再比较）。

- [ ] **Step 6: 实现 `internal/mcp/auth.go`**

`TokenVerifier` 的默认实现放 `internal/api` 或 `internal/mcp`：用 `mcp_tokens` 表查 `token_hash = SHA-256(明文)`，`revoked_at IS NULL` 且（`expires_at IS NULL OR expires_at > NOW()`）；成功后更新 `last_used_at`。查不到或已吊销/过期 → `ErrInvalidToken`（**统一错误**，不区分原因）。

- [ ] **Step 7: 实现 `internal/mcp/tools.go`**

两个工具的 `inputSchema`（JSON Schema 2020-12）：

`search_vulnerabilities`：
```json
{"type":"object","additionalProperties":false,"properties":{
  "software_name":{"type":"string"},
  "version":{"type":"string"},
  "keyword":{"type":"string"},
  "sort":{"type":"string","enum":["cvss","published_desc","published_asc","type"]},
  "page":{"type":"integer","minimum":1},
  "page_size":{"type":"integer","minimum":1,"maximum":100},
  "include_withdrawn":{"type":"boolean"},
  "enable_semantic":{"type":"boolean"},
  "enable_rerank":{"type":"boolean"}},
 "anyOf":[{"required":["software_name"]},{"required":["keyword"]}]}
```
`get_vulnerability`：
```json
{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"string"}}}
```
两者都要 `outputSchema`，`get_vulnerability` 的 outputSchema required 含 `primary_id`、`title`、`severity`、`status`、`version_match`、`source_ids`。

业务错误（如 ID 不存在）用 `isError: true` 的结果返回；协议错误用 `-32602`。

- [ ] **Step 8: 实现 `internal/api/handlers_search.go` 与装配 `/mcp`**

`POST /api/v1/vulnerabilities/search` 请求体与工具入参一致，响应 `{items,total,page,page_size,enhancement_status,degraded,degraded_reason}`；`GET /api/v1/vulnerabilities/{id}` 返回详情。

`cmd/diting/main.go`：`r := api.NewRouter(deps)` 后 `r.Any("/mcp", gin.WrapH(mcp.NewHandler(deps)))`。

- [ ] **Step 9: 运行测试确认通过**

Run: `source .toolchain/env.sh && go test ./internal/mcp/ ./internal/api/`
Expected: 全部 PASS

- [ ] **Step 10: 提交**

Run: `git add -A && git commit -m "feat: MCP 服务——JSON-RPC 核心、HTTP 传输、discover、tools 与 Bearer 认证"`
Expected: 提交成功。

---

### Task 16: 端到端冒烟与文档

**Files:**
- Create: `internal/api/smoke_test.go`
- Create: `docs/README-dev.md`
- Create: `CHANGELOG.md`（新建，维护变更日志）
- Modify: `README.md`（新建，说明如何跑起来）

**Interfaces:**
- Consumes: 全部前序任务
- Produces: 一条可重复的端到端验证路径（文档 + 测试）

- [ ] **Step 1: 写失败的测试**

`internal/api/smoke_test.go`：

```go
func TestEndToEnd_SearchThroughRESTAndMCP(t *testing.T) {
    // 1. 建库、迁移
    // 2. 直接用 etl.Pipeline 灌入一条 fake 源记录（nginx 1.0-1.9 受影响）
    // 3. 启动 router + mcp handler
    // 4. admin setup + 登录拿 cookie
    // 5. REST 搜索 "nginx" → 命中
    // 6. 创建 MCP token（直接插库），用 Bearer 调 tools/call search_vulnerabilities → 同样命中，且 _meta 含 com.diting/degraded
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `source .toolchain/env.sh && go test ./internal/api/ -run TestEndToEnd`
Expected: FAIL（若前面任务未完成会 panic/失败，按报错定位修复）

- [ ] **Step 3: 实现直到测试通过**

只做让端到端路径贯通所需的最小改动，不新增功能。

- [ ] **Step 4: 写 `README.md`、`CHANGELOG.md` 与 `docs/README-dev.md`**

README.md：项目简介、架构图（抄 spec §5）、依赖（Go 1.27、PostgreSQL 18.3 + pgvector）、快速开始（复制 `.env.example` 为 `.env` 并填入远程库连接串 → `make migrate` → `make build` → `./bin/diting serve`）、默认端口 9191、bootstrap token 用法。**不再写 `docker compose` 步骤**：项目使用自有远程数据库，不提供容器编排。

CHANGELOG.md：按仓库约定（AGENTS.md §6）用 markdown 维护，格式为：

```md
### v0.1.0  2026-12-04
摘要
1. 添加了什么功能
2. 修复了什么问题
3. 修改或优化了那些东西
```

本计划范围为 M1 后端底座，对应版本号 **v0.1.0**（首版；不写主版本号升级）。

docs/README-dev.md：开发环境说明（`.toolchain/env.sh`、数据库连接串、跑测试方式、MCP Inspector 手工验证步骤）。

- [ ] **Step 5: 运行全部测试确认通过**

Run: `source .toolchain/env.sh && go build ./... && go vet ./... && gofmt -l . && go test ./...`
Expected: 全部 PASS；`gofmt -l` 无输出；`go vet` 无告警。

- [ ] **Step 6: 提交**

Run: `git add -A && git commit -m "test: 端到端冒烟测试与开发文档"`
Expected: 提交成功。

---

## 后续计划（本计划不含，另起计划）

- **计划 2**：前端脚手架（Next.js App Router + shadcn base + 静态导出 + Go embed 托管）、登录页、搜索页、admin 页面（users/tokens/settings/etl/audit）。
- **计划 3**：M1.5 多因子（TOTP + 恢复码 + Passkey + usernameless 登录 + 个人中心）。
- **计划 4**：M2 向量增强（pgvector 迁移、Embedding 客户端、异步队列、语义检索、融合、Rerank、换维度重建）。
- **计划 5**：M3 交付（Rerank 上线、AVD 适配器、合规导出、审计只读界面、部署文档、发布）。
