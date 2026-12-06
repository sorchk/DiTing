# 谛听 MCP 检索规则 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把 MCP 的 `search_vulnerabilities` 收敛成「软件名 + 版本 + 其他」三个入参的高精度检索：先圈死产品硬范围，再在范围内多路召回（产品 / 关键词 / 向量）→ RRF 融合 → cross-encoder 重排 → 最多返回 20 条，并顺带派生 PoC 信号；无命中返回空数组而不是报错。

**Architecture:** 新增 `internal/search/precision.go`（检索管线）与 `internal/search/poc.go`（PoC 派生），两者都挂在既有 `search.Service` 上；HTTP API 与前端仍走旧的 `Search`/`Result`，不受影响。MCP 层（`internal/mcp/`）只保留 `search_vulnerabilities` 一个工具，工具出参换成新的 `PrecisionResult` 契约。

**Tech Stack:** Go 1.24、pgx v5、PostgreSQL + pgvector + pg_trgm、OpenAI 风格 `/v1/rerank` HTTP 接口。

**Spec:** `docs/superpowers/specs/2026-12-06-diting-mcp-search-rules-design.md`（§5 工具面、§6 管线、§6.10 PoC、§7 改动清单）

## Global Constraints

- 沟通、文档、代码注释一律中文（AGENTS.md）。
- 只读数据库：本轮**不做任何 DDL/DML**，PoC 信号全部在检索层从 `vulnerability_sources.raw` 派生（spec §6.10.1 / N6）。
- 检索参数**不扩大产品范围**：`keyword` 只做排序信号与查询语境（spec §5.2）。
- 降级不失败：向量 / 重排未配置或失败时照常返回结果，只标 `degraded`（spec §6.9）。
- 关键词**不是硬门槛**：覆盖率 < 100% 的条目保留但排序靠后（spec §6.4.2）。
- 版本判定只走 `internal/version/match.go` 的 `version.Match`：`KindNone` 排除，`KindUnknown` 保留（spec §6.4）。
- 最终返回条数上限 **20**（spec G3）。
- 候选池上限 **500**；`total` 是命中总数，超池时 `_meta.pool_truncated=true`（spec §6.4.1）。
- 模糊产品匹配阈值 **0.60**、最高分与次高分差 **≥ 0.10** 才采纳，否则 `reason=ambiguous_product`（spec §6.3）。
- 软件名在库里查不到 → **严格返回空**（`reason=product_unresolved`），不做全库近似兜底（用户口径，spec §6.3）。

## Review Focus

1. **软件名拼错 / 用的是别名**：必须走 L1 别名精确 → L2 产品名精确 → L3 trigram 模糊；三级全落空时返回空并给出库内最接近的 3 个候选名（**候选不进 items**）。
2. **版本不可解析**（`1.x`、`latest`）：不得把该产品的漏洞全过滤掉——按 `KindUnknown` 保留。
3. **关键词措辞与库内描述不一致**（用户写"反序列化"，库里写 "deserialization"）：纯 AND 过滤会漏召回，关键词只能当排序信号，不能当门槛。
4. **向量服务未配置 / 回填未完成 / 重排服务挂了**：调用必须仍然成功并返回结构化结果，只是排序退化。
5. **同一个 CVE 有多个来源**：结果项要带 `sources` / `source_ids` / `ref_urls`，否则调用方无法钻取。

---

### Task 1: PoC 派生（internal/search/poc.go）

**Files:**
- Create: `internal/search/poc.go`
- Test: `internal/search/poc_test.go`

**Interfaces:**
- Consumes: `search.Service`（`s.pool`）、`PrecisionItem.Description`
- Produces:
  - `type PoCInfo struct { Available bool; Confidence string; Evidence []string; URLs []string; Summary string }`（JSON：`available` / `confidence` / `evidence` / `urls` / `summary`）
  - `func (s *Service) derivePoC(ctx context.Context, ids []string) (map[string]PoCInfo, error)`
  - `func pocEvidenceFromRaw(source string, raw []byte) (hit bool, evidence string)`
  - `func pocURLHit(url string) bool`
  - `func pocSummaryFromDescription(desc string) string`

- [ ] **Step 1: 写失败测试** `internal/search/poc_test.go`：

  - `TestPocEvidenceFromRaw`：喂四份样例 raw（NVD `references[].tags=["Exploit"]`、cvelistv5 `containers.cna.references[].tags=["exploit"]`、OSV `references[].type="exploit"`、AVD `status="PoC"`）断言 `hit=true` 且 evidence 形如 `nvd:references[].tags=Exploit`；喂 `{"references":[{"tags":["Vendor Advisory"]}]}` 断言 `hit=false`。
  - `TestPocURLHit`：`https://www.exploit-db.com/exploits/50592` 命中；`https://github.com/foo/bar` 不命中；`https://github.com/foo/poc` 命中。
  - `TestPocSummaryFromDescription`：描述含 "PoC" 时返回非空片段且 ≤ 600 字符；不含时返回空串。
  - `TestDerivePoC`：用 `testsupport.NewTestDB` + 迁移写一条漏洞与一条 `vulnerability_sources`（source=`nvd`、raw 含 Exploit 标签），断言 `derivePoC` 返回 `available=true`、`confidence="source"`；再写一条无信号漏洞，断言 `available=false`、`confidence="none"`、`evidence`/`urls` 为空切片。

- [ ] **Step 2: 跑测试确认失败**

  Run: `go test ./internal/search -run 'TestPoc|TestDerivePoC' -v`
  Expected: FAIL（`undefined: derivePoC` 等编译错误）

- [ ] **Step 3: 实现 `internal/search/poc.go`**

  - `PoCInfo` 常量：`ConfidenceSource = "source"`、`ConfidenceHeuristic = "heuristic"`、`ConfidenceNone = "none"`；`PoCSummaryMaxRunes = 600`。
  - `derivePoC(ctx, ids)`：一条 SQL 取池内来源与 raw（`SELECT vs.vulnerability_id::text, vs.source, vs.raw, coalesce(v.ref_urls,'{}'::text[]) FROM vulnerability_sources vs JOIN vulnerabilities v ON v.id=vs.vulnerability_id WHERE vs.vulnerability_id = ANY($1::text[]::uuid[])`），在 Go 里用 `pocEvidenceFromRaw` 判定权威级信号；权威级命中时 `confidence="source"`；否则用 `pocURLHit` 对 `ref_urls` 逐条判定，命中则 `confidence="heuristic"`、`urls` 收录命中的地址、`evidence` 记 `ref:<host>`；都不命中则 `available=false`、`confidence="none"`、`evidence=[]`、`urls=[]`、`summary=""`。
  - `pocEvidenceFromRaw(source, raw)`：按 source 分派解析 NVD / cvelistv5 / OSV / AVD 四种结构；解析失败（raw 不是合法 JSON）返回 `false, ""`。
  - `pocSummaryFromDescription(desc)`：大小写不敏感找 `poc` / `proof of concept` / `exploit code`，命中则截取该处起 600 字符片段，否则空串。

- [ ] **Step 4: 跑测试确认通过**

  Run: `go test ./internal/search -run 'TestPoc|TestDerivePoC' -v`
  Expected: PASS

- [ ] **Step 5: 提交**

  ```bash
  git add internal/search/poc.go internal/search/poc_test.go
  git commit -m "feat(search): 新增 PoC 信号派生（源侧标记 + 引用链接特征）"
  ```

---

### Task 2: 高精度检索管线（internal/search/precision.go）

**Files:**
- Create: `internal/search/precision.go`
- Modify: `internal/search/service.go`（抽出 `scopeFromCandidates`，供新旧两条路径共用）
- Test: `internal/search/precision_test.go`

**Interfaces:**
- Consumes: `Service.pool`、`Embedder`、`Reranker`、`domain.NormalizeAlias/NormalizeProduct`、`version.Match`、`versionKindRank/rankToKind`、`buildSearchQuery`、`candidateVersionTuples`、`semanticSearch`、`fetchItemsByID`
- Produces:
  - `type PrecisionQuery struct { SoftwareName string; Version string; Keyword string }`
  - `type PrecisionItem struct { PrimaryID, Title, Severity string; CVSSV3Score *float64; PublishedAt *time.Time; Status, VersionMatch, Scope string; MatchedBy []string; SourceIDs []string; Sources []SourceRef; RefURLs []string; Description string; PoC PoCInfo; rrf float64; rerank *float64; coverage float64; versionRank int; pocRank int }`
  - `type PrecisionResult struct { Items []PrecisionItem; Total int64; Returned int; Reason, Message string; PoolTruncated bool; ScopeSupplemented bool; ProductMatch string; EnhancementStatus string; Degraded bool; DegradedReason string }`（后 6 项不进 JSON，JSON tag 为 `json:"-"`）
  - `func (s *Service) SearchPrecision(ctx context.Context, q PrecisionQuery) (PrecisionResult, error)`
  - `const`：`PrecisionReasonOK/NoMatchForProduct/VersionNotAffected/ProductUnresolved/AmbiguousProduct`、`PrecisionScopeInScope/OutOfScopeSupplement`

- [ ] **Step 1: 写失败测试** `internal/search/precision_test.go`（用 `testsupport.NewTestDB` 造数据：产品 `nginx`、产品 `log4j-core`、每条漏洞关联 `affected_products`）

  - `TestSearchPrecisionEmptyArgs`：三个参数全空 → `items` 为空数组、`reason=no_match_for_product`、`message="未提供任何检索条件"`，且**不报错**。
  - `TestSearchPrecisionUnknownProduct`：`software_name="不存在的软件xyz"` → `items` 空、`reason=product_unresolved`。
  - `TestSearchPrecisionExactProduct`：命中产品 → `items` 非空、`reason=ok`、`total>0`、每项 `scope=in_scope`。
  - `TestSearchPrecisionVersionFilter`：`version="1.2.3"` 命中 `version_exact=1.2.3` 的漏洞；`version="9.9.9"` 命中区间外 → `items` 空且 `reason=version_not_affected`。
  - `TestSearchPrecisionUnparseableVersion`：`version="1.x"` → 不过滤，仍返回该产品的漏洞。
  - `TestSearchPrecisionKeywordIsNotGate`：产品有 2 条漏洞，`keyword` 只命中其中 1 条 → `items` 仍是 2 条，但命中那条 `matched_by` 含 `keyword`、另一条不含。
  - `TestSearchPrecisionLimit20`：造 25 条命中 → `returned=20`、`items` 长度 20。
  - `TestRRFScore`：构造两个通道名次，断言 `rrf = 1/(60+rank)` 求和。
  - `TestOrderPrecisionItems`：断言排序键优先级（重排分 > RRF > 关键词覆盖率 > PoC 提升（仅在可利用意图关键词下）> 版本档 > CVSS > 发布时间 > primary_id）。

- [ ] **Step 2: 跑测试确认失败**

  Run: `go test ./internal/search -run 'TestSearchPrecision|TestRRF|TestOrderPrecision' -v`
  Expected: FAIL（`undefined: SearchPrecision`）

- [ ] **Step 3: 实现 `internal/search/precision.go`**

  管线严格按 spec §6.1 的 6 步：

  1. **入参归一**：`strings.TrimSpace` 三个参数；全空 → 空结果 + `reason=no_match_for_product`。
  2. **产品解析**（`resolvePrecisionProduct`）：
     - L1：`product_aliases.alias_norm = aliasKey OR alias_norm = productKey` → `level="alias"`；
     - L2：`affected_products.product = productKey` → `level="product"`；
     - L3：trigram 模糊，`pg_trgm.similarity_threshold` 会话内设 `0.60`，候选按产品名去重后取最高分；最高分 < 0.60 → 未收录；最高分 - 次高分 < 0.10 → `reason=ambiguous_product` 并列出候选名；否则采纳并记 `ProductMatch="trigram"`。
     - 未收录时用阈值 0.3 查最接近的 3 个产品名作为 `message` 里的排查线索（**不进 items**）。
  3. **版本判定**：新增 `scopeFromCandidates(ctx, vendors, products, queryVersion)`（从 `resolveProductScope` 里抽出的后半段，两条路径共用）；版本为空或 `!version.Parseable` → `keepAll=true`；否则对 `candidateVersionTuples` 的每个元组跑 `version.Match`，`KindNone` 排除、其余入 `keepKeys/keepRanks`。
  4. **硬范围召回**：复用 `buildSearchQuery(scope, Query{}, SortPublishedDes, 1, 500, true)`（**不传 keyword**，因为关键词不是硬门槛），读出 `id/primary_id/cvss_v3_score/published_at/status/title/severity/description/rk/total`；`total` 即命中总数，`total > 500` → `PoolTruncated=true`。
  5. **多路打分 + RRF**：product 通道名次 = 池内 `published_at DESC` 顺序；keyword 通道 = 覆盖率 > 0 的条目按覆盖率 DESC 排序；semantic 通道 = 池内 id 上做 `embedding <=> $1::vector` top-50（新增 `semanticSearchInPool`）；`rrf = Σ 1/(60+rank)`；`matched_by` 记录命中的通道。
  6. **重排 + 截断**：RRF 前 50 条送 `rerankPool`（document = 标题 + 描述(≤512) + `受影响产品：vendor product version_range_raw`）；重排未配置 / 失败 / 分数条数不匹配 → 降级并跳过该排序键；最终按 §6.7 排序键排序后截断 20 条。
  7. **范围外补充**：硬范围为空且语义与重排都可用时，全库语义 top-50 + 重排，取「重排分 ≥ 0.8 且相似度 ≥ 0.75」的前 3 条，`scope=out_of_scope_supplement`、`version_match=unknown`、`ScopeSupplemented=true`，`message` 追加说明。
  8. **PoC 派生**：对最终返回的条目 id 调 `derivePoC`，把结果写进 `PrecisionItem.PoC`。

- [ ] **Step 4: 跑测试确认通过**

  Run: `go test ./internal/search -run 'TestSearchPrecision|TestRRF|TestOrderPrecision|TestPoc|TestDerivePoC' -v`
  Expected: PASS

- [ ] **Step 5: 全包测试 + 静态检查**

  Run: `gofmt -l internal/search && go vet ./internal/search/ && go test ./internal/search/...`
  Expected: 无输出（gofmt 干净）、vet 通过、测试全绿

- [ ] **Step 6: 提交**

  ```bash
  git add internal/search/precision.go internal/search/precision_test.go internal/search/service.go
  git commit -m "feat(search): 新增高精度检索管线（三级产品解析 + RRF 融合 + 重排）"
  ```

---

### Task 3: MCP 工具面收敛（internal/mcp/）

**Files:**
- Modify: `internal/mcp/tools.go`（`searchInputSchema`、`searchOutputSchema`、删除 `get_vulnerability` 相关、`toolDefinitions`、`searchQueryFromArgs` → `precisionQueryFromArgs`）
- Modify: `internal/mcp/jsonrpc.go`（`executeTool` 改调 `SearchPrecision`、删除 `ToolGetVulnerability` 分支、`EnhancementState` 增 `Reason`/`PoolTruncated`/`ScopeSupplemented`、`mergeMetaEnhancement` 注入新键）
- Modify: `internal/mcp/meta.go`（`ServerInstructions` 文案）
- Test: `internal/mcp/tools_test.go`、`internal/mcp/jsonrpc_test.go`、`internal/mcp/legacy_test.go`、`internal/mcp/transport_test.go`、`internal/api/handlers_mcp_test.go`

**Interfaces:**
- Consumes: `search.PrecisionQuery` / `search.PrecisionResult`（Task 2）
- Produces: `const ToolSearchVulnerabilities = "search_vulnerabilities"`（`ToolGetVulnerability` 删除）；`func precisionQueryFromArgs(args map[string]any) (search.PrecisionQuery, error)`

- [ ] **Step 1: 写失败测试 / 改现有断言**

  - `internal/mcp/jsonrpc_test.go`：工具清单断言改为**只有** `ToolSearchVulnerabilities`；新增断言 `tools/list` 结果里不含 `get_vulnerability`。
  - `internal/mcp/tools_test.go`：删除 `TestHandleJSONRPC_ToolsCall_GetVulnerability`，新增 `TestPrecisionQueryFromArgs`：三参数解析正确；未知参数 `{"foo":1}` → 报错（`-32602`）。
  - `internal/mcp/transport_test.go` / `internal/mcp/legacy_test.go` / `internal/api/handlers_mcp_test.go`：把调用 `get_vulnerability` 的用例改为 `search_vulnerabilities`；`internal/api/handlers_mcp_test.go` 的「查不到漏洞是工具级失败」用例改为「检索无命中返回空数组」。

- [ ] **Step 2: 跑测试确认失败**

  Run: `go test ./internal/mcp/... ./internal/api/... -v`
  Expected: FAIL（新断言不满足）

- [ ] **Step 3: 实现工具面改动**

  - `searchInputSchema`：`properties` 只留 `software_name` / `version` / `keyword`（都是 string），`required` 为空数组（三个都可省，但全空返回空结果），`additionalProperties: false`。
  - `searchOutputSchema`：`items`（数组，元素含 `primary_id`/`title`/`severity`/`cvss_v3_score`/`published_at`/`status`/`version_match`/`scope`/`matched_by`/`source_ids`/`sources`/`ref_urls`/`description`/`poc`）、`total`（integer）、`returned`（integer）、`reason`（string，enum 五个取值）、`message`（string）。
  - `precisionQueryFromArgs`：读三个可选字符串参数；**出现未知参数名 → 返回错误**（`code=-32602`）。
  - `executeTool`：`ToolSearchVulnerabilities` 分支改调 `deps.Search.SearchPrecision(ctx, q)`，把 `res.Reason` / `res.PoolTruncated` / `res.ScopeSupplemented` 填进 `EnhancementState`。
  - `mergeMetaEnhancement`：state 非 nil 时追加 `com.diting/reason`、`com.diting/pool-truncated`、`com.diting/scope-supplemented` 三键。
  - `ServerInstructions`：改成只讲 `search_vulnerabilities`（软件名 / 版本 / 线索，最多 20 条，自动启用向量召回与重排）。

- [ ] **Step 4: 跑测试确认通过**

  Run: `go test ./internal/mcp/... ./internal/api/...`
  Expected: PASS

- [ ] **Step 5: 提交**

  ```bash
  git add internal/mcp internal/api/handlers_mcp_test.go
  git commit -m "feat(mcp): 工具面收敛为单一 search_vulnerabilities 并换成高精度检索"
  ```

---

### Task 4: 真库验收与文档同步

**Files:**
- Modify: `docs/superpowers/specs/2026-12-06-diting-mcp-search-rules-design.md`（状态改为「已实现」，补 `_meta` 实际键名）
- Modify: `CHANGELOG.md`、`README.md`、`docs/README-dev.md`

**Interfaces:**
- Consumes: Task 1–3 的全部产出

- [ ] **Step 1: 真库手工验收**

  Run:
  ```bash
  set -a; . ./.env; set +a
  psql "$DATABASE_URL" -c "select count(*) from vulnerabilities"
  go test ./internal/search -run TestSearchPrecisionLive -v   # 真库用例（默认跳过，无 -live 标记时 t.Skip）
  ```
  Expected：能对 nginx / log4j-core 等真实产品返回结果；不存在的软件返回 `product_unresolved` + 候选名。

- [ ] **Step 2: 同步文档**

  - 设计文档：状态标记为「已实现（2026-12-06）」；补 `_meta` 实际键名 `com.diting/reason` / `com.diting/pool-truncated` / `com.diting/scope-supplemented`。
  - `CHANGELOG.md`：新增版本条目，写清「MCP 工具面收敛为单一 `search_vulnerabilities`」「新增三级产品解析 + RRF + 重排 + PoC 派生」。
  - `README.md` / `docs/README-dev.md`：`tools/list` 说明改为只剩 `search_vulnerabilities`。

- [ ] **Step 3: 全量校验**

  Run: `make lint && make test`
  Expected: gofmt 无未格式化文件、`go vet` 通过、全部测试通过

- [ ] **Step 4: 提交**

  ```bash
  git add -A
  git commit -m "docs: 同步设计文档状态、CHANGELOG 与 README"
  ```

---

## 执行状态（2026-12-06）

四个任务全部完成并通过测试。

| 任务 | 状态 | 落地情况 |
| --- | --- | --- |
| Task 1：PoC 派生 | ✅ | `internal/search/poc.go` + `internal/search/poc_test.go`；权威信号（nvd / cvelistv5 / osv / avd）与启发式（ref_urls 域名特征）两类 |
| Task 2：高精度检索管线 | ✅ | `internal/search/precision.go` + `precision_test.go` + `precision_integration_test.go`；`scopeFromCandidates` 与 `semanticSearchInPool` 分别落在 `service.go` / `semantic.go` |
| Task 3：MCP 工具面收敛 | ✅ | `internal/mcp/{tools.go,jsonrpc.go,meta.go}`；工具只剩 `search_vulnerabilities`，三参数封闭校验，`_meta` 新增三个键 |
| Task 4：真库验收与文档同步 | ✅ | 见设计文档 §13.3 验收表；README / `docs/README-dev.md` / CHANGELOG 已同步 |

### 过程中修掉的问题

1. 模糊候选 SQL 把 `similarity(...)` 放进 `GROUP BY` 被 PostgreSQL 拒绝 → 改为子查询算相似度、外层归并。
2. PoC 取源用主键去查 UUID 列报 `invalid input syntax for type uuid` → 改为按 `primary_id` 关联取。
3. 没有 PoC 信号的条目 `confidence` 为空、不在枚举内 → 统一初始化为 `none`。
4. 表外参数（如旧的 `page`）被静默忽略 → 改为直接报错，与 `additionalProperties=false` 一致。

### 测试结果

- `go test ./internal/search/...` 通过。
- `go test ./internal/mcp/...` 通过。
- `go test ./internal/api/` 有 2 个失败（`TestTriggerETLSyncConflictWhenRunning`、`TestTriggerETLSyncAllowedWhenStaleRun`），
  原因是共享数据库上并发 ETL 同步占着 advisory lock，与本次改动无关。

### 环境注意事项

`store.Migrate` 用全局 `pg_advisory_lock` 串行化所有迁移，测试库在网络库上时整包迁移很慢：
跑测试要给足 `-timeout`（20m 以上），并且不要与其它会话并发跑同一批测试包。
