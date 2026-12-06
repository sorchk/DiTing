# 谛听 MCP 漏洞检索规则设计（`search_vulnerabilities`）

- 日期：2026-12-06
- 状态：待评审（用户已裁定：未收录产品严格返回空；工具面只保留一个工具三个参数；PoC 信号以检索层派生方式纳入，见 §6.10）
- 影响版本：**v0.9.0**（次版本号：MCP 工具面为不兼容变更，见 §10）
- 关联：[谛听主设计文档](./2026-12-04-diting-design.md) 的检索与 MCP 章节
- 涉及代码：`internal/mcp/`、`internal/search/`、`internal/version/`、`internal/rerank/`（PoC 派生为新增只读逻辑，不涉及 ETL 与表结构）

---

## 1. 意图与背景

谛听对外的 MCP 接口目前暴露两个工具：

- `search_vulnerabilities`（`internal/mcp/tools.go:18` `searchInputSchema`）：12 个入参 —— `software_name` / `version` / `keyword` / `id` / `source` / `sort` / `page` / `page_size` / `include_withdrawn` / `enable_semantic` / `enable_rerank`；
- `get_vulnerability`（`internal/mcp/tools.go:85` `getInputSchema`）：按主键取详情。

这套工具面是**照着 Web 检索页的查询表单**设计的，暴露给 MCP 客户端后有三个问题：

1. **调用方要自己编排参数**：`id`、`source`、`sort`、分页这些是给人操作界面用的旋钮，让模型去填 `enable_semantic=false` 只会让它放弃本可以用的能力；而 `page`/`page_size` 对"这个软件有哪些漏洞"这种问题毫无意义。
2. **检索质量不达标**：`internal/search/semantic.go:170` `applySemanticEnhancement` 把语义结果当"补充召回"**追加到当页尾部**、不参与排序；`internal/search/rerank.go:61` `applyRerank` 只对**当前页**重排。结果是"最匹配的漏洞"和"排在后面的但其实更相关的漏洞"混在一起，模型拿到前 20 条常常漏掉真正的答案。
3. **一个工具干两件事**：`get_vulnerability` 与 `search_vulnerabilities` 的结果字段高度重叠（`primary_id`/`title`/`severity`/`status`/`version_match`/`source_ids`/`sources`/`ref_urls`/`description`），拆成两个工具让模型多一次往返。

本设计的核心命题：**把 MCP 检索从"网页查询表单"改造成"问答式检索"**——调用方只描述"哪个软件、什么版本、还有什么线索"，服务端自己决定怎么召回、怎么排序、返回哪几条。

用户原始需求（2026-12-06）：

> mcp 仅需要 search_vulnerabilities 这一个工具，用于搜索某个软件存在哪些漏洞。参数有三个：软件名称、版本号、其他（可能是软件名、软件描述、漏洞描述等等一段相关的文字）；如果没有符合条件的漏洞则返回空，如果有则按漏洞登记和重排序的优先级选出前几个（最多 20 个）。你帮我设计一下搜索规则，尽量搜索出最符合的（支持向量化搜索和结果重排序）。

---

## 2. 目标 / 非目标 / 反目标

### 目标

- G1：MCP 只保留 `search_vulnerabilities` 一个工具，入参收敛为 `software_name`、`version`、`keyword` 三个。
- G2：向量检索与重排**自动启用**，调用方不参与开关；服务不可用时降级而非报错。
- G3：结果按"最符合"排序，**硬上限 20 条**，且排序规则稳定、可复现（同样输入 → 同样输出顺序）。
- G4：产品范围严格——只返回**确属该软件**的漏洞；软件未收录时返回空并说明原因，不混入其它软件的漏洞。
- G5：版本判定沿用 `internal/version/match.go` 的既有语义（exact/range/unknown/none），不另造一套。
- G6：MCP 检索行为与 Web 检索页（HTTP API）**互不影响**：改 MCP 不改 `internal/api/handlers_search.go` 的分页/排序/来源过滤语义。
- G7：空结果与降级**可区分**：调用方能一眼看出"没有漏洞"还是"软件没收录"还是"增强服务挂了"。
- G8：结果项带 **PoC 信号**（是否有可利用的 PoC、证据来源、PoC 链接），让"这个漏洞有没有现成利用代码"这类问题不必二次检索。

### 非目标

- N1：不改 ETL / 数据入库 / 漏洞库表结构。
- N2：不改 Web 前端检索页的行为与接口。
- N3：不新增第三方依赖（语义与重排走现有的 `Embedder` / `Reranker` 抽象）。
- N4：不实现跨库检索、不做多库联邦。
- N5：不做"漏洞关联图谱""相似漏洞推荐"这类超出检索本身的能力。
- N6：不抓取外部站点补全 PoC 正文（exploit-db / GitHub 等），只给"有没有"与链接（理由见 §6.10）。

### 反目标

- A1：不做"保底返回最近更新漏洞"的兜底——空结果必须是真的空，否则模型会把不相关漏洞当成答案。
- A2：不为了召回率牺牲产品范围：宁可在该产品内少排一条，也不要混入别的软件的漏洞。
- A3：不把 `sort`/`page` 之类旋钮以"兼容"名义留在 MCP 工具面上——那是把网页表单搬过来，不是智能检索。

---

## 3. 约束

- C1：MCP 工具面变更属**对外不兼容变更**，必须同步 `README.md`、`CHANGELOG.md`，并在文档中给出旧参数迁移说明（§10）。
- C2：复用既有语义/重排抽象：`internal/search/service.go:163` `Service{embedder, reranker}`，二者为 nil 时分别降级为 `embedding_not_configured` / `rerank_not_configured`。
- C3：重排超时 3s（`internal/search/rerank.go:41` `rerankTimeout`），重排文档长度上限 512 字符（`internal/search/rerank.go:47` `rerankDocMaxRunes`），沿用不放大。
- C4：语义召回规模沿用 `internal/search/semantic.go:57` `semanticTopK=50`、`semantic.go:62` `semanticEfSearch=100`。
- C5：默认只检索 `vulnerabilities.status='active'` 的记录（与 `internal/search/service.go:916` `buildSearchQuery` 现行口径一致），withdrawn 不进结果。
- C6：候选池截断必须显式告知（`_meta.pool_truncated`），不允许静默丢条目。
- C7：版本判定语义不变：`KindUnknown` 表示"信息不足、不得据此过滤"，`KindNone` 表示"确定不受影响、必须过滤"（`internal/version/match.go:3-12` 的硬约束，**漏报 > 多报**）。
- C8：数据库结构不变 → 本轮**无迁移文件、无 `docs/db/*.sql`**。
- C9：`additionalProperties=false` 保持不变：未知参数直接报 `invalid params`，不做静默忽略。

---

## 4. 方案取舍（Approaches）

### 4.1 新建独立管线 vs 改造现有 `Search`

| 方案 | 做法 | 取舍 |
| --- | --- | --- |
| **A（选定）** 新增 `search.Service.SearchPrecision`，MCP 走新管线，HTTP API 继续走 `Search` | 新的检索入口 + 新的结果结构体，底层复用 `resolveProductScope` / `version.Match` / `semanticSearch` / `Reranker` | **HTTP API 行为零风险**（分页、排序、来源过滤、关键字全表扫的既有性能特征全不动）；新管线可以自由定义"硬范围 + 池 + RRF + 重排"；代价是多一套入口、两套结果结构（前者是给机器的，后者是给人的，字段本就不同） |
| B 就地改造 `Search`，加一个"精确模式"开关 | `Query` 加 `Mode` 字段，`Search` 内部分支 | 入口统一，但 `Search` 已有 8 个可选参数与 `buildSearchQuery` 的复杂分支，再塞一条语义差别很大的管线会让"当页重排 / 语义补充"两套逻辑互相纠缠；HTTP API 回归风险不可接受 |
| C 保留全部 12 个参数，只是加个"智能排序"开关 | 在现有 `sort` 枚举里加 `smart` | 工具面没有变窄，等于没解决用户诉求；模型仍需自己填旋钮 |

**选定 A。** 核心理由：MCP 与 HTTP API 的调用方不同——HTTP API 的调用方是前端，参数由表单决定；MCP 的调用方是模型，参数应由检索服务自己收敛成"产品 + 版本 + 线索"。两条路径的目标函数不同，不该共用同一个入口。

### 4.2 召回模型：范围并集 vs 先定范围再排序

| 方案 | 做法 | 取舍 |
| --- | --- | --- |
| **A（选定）** 先定硬范围（产品通道），再在范围内做关键词/语义/重排 | 产品 SQL 圈定集合 S → S 内多路打分融合 → 精排 | 结果**一定属于该软件**，直击"最符合"；版本判定天然在 SQL 层完成；代价是范围外条目进不来（漏关联的漏洞会漏） |
| B 三路召回取并集后 RRF 融合 | 产品/关键词/语义各自全库召回，RRF 融合 | 召回更高，但会把别的软件的漏洞混进结果——用户诉求是"这个软件有哪些漏洞"，混入即错 |
| C 全库向量召回 + 重排，不做产品硬过滤 | 只用语义与重排选最像的 | 实现最简单，但"版本 1.2.3 的 struts 有哪些漏洞"这种问题会答成"全库最像 struts 的 20 条" |

**选定 A，但保留一条受限兜底**（§6.6）：范围 S 为空时，允许最多 3 条"范围外强命中"补充，且必须标 `scope=out_of_scope_supplement`。这解决的是"漏洞库里某条记录没关联 affected_products"的数据质量问题，而不是为了召回率放宽标准——补充条目在输出里显式标记，模型能看见它不在范围内。

### 4.3 MCP 只留一个工具

**选定。** `get_vulnerability` 下线，详情字段随 `items` 逐条带出（`sources` / `ref_urls` / `description` 已在 `internal/search/service.go:135` `Item` 里存在，只是当前 MCP 的 `searchOutputSchema` 没有暴露 `cvss_v3_score` / `published_at` / `description`）。HTTP API 的详情接口与前端详情页不受影响。

---

## 5. MCP 工具面

### 5.1 工具清单

| 工具名 | 标题 | 说明 | 入参 | 出参 |
| --- | --- | --- | --- | --- |
| `search_vulnerabilities` | 检索漏洞 | 按软件名、版本与线索检索本地漏洞库，自动启用向量召回与结果重排，最多返回 20 条最匹配的结果 | `software_name`、`version`、`keyword` | `items[]`、`total`、`reason`、`_meta` |

`get_vulnerability` 从 `ToolDefinitions()`（`internal/mcp/tools.go:110`）移除，`executeTool`（`internal/mcp/jsonrpc.go:252`）中的 `ToolGetVulnerability` 分支同步删除。

### 5.2 入参语义

| 参数 | 类型 | 必填 | 语义 |
| --- | --- | --- | --- |
| `software_name` | string | 强烈建议 | 软件名。走 §6.3 的三级产品解析。**与 `version` 冲突时以本参数为准**。为空时不限定产品范围（见下方「三种空语义」） |
| `version` | string | 否 | 软件版本。走 `version.Match` 判定；`software_name` 为空时本参数不参与范围判定；无法解析（如 `1.x`）时按 `KindUnknown` 处理，不过滤 |
| `keyword` | string | 否 | 「其他」：一段相关文字。可能是软件名补充、软件描述、漏洞类型或现象描述。它**既做关键词过滤，又做语义/重排的查询语境**，但**不扩大产品范围** |

`additionalProperties: false` 保持；`id` / `source` / `sort` / `page` / `page_size` / `include_withdrawn` / `enable_semantic` / `enable_rerank` 全部移除。未知参数 → `-32602 invalid params`（C9）。

### 5.3 输出契约

```jsonc
{
  "items": [
    {
      "primary_id": "CVE-2021-44228",
      "title": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP…",
      "severity": "critical",
      "cvss_v3_score": 10.0,
      "published_at": "2021-12-10T10:15:00Z",
      "status": "active",
      "version_match": "range",          // exact | range | unknown
      "scope": "in_scope",               // in_scope | out_of_scope_supplement
      "matched_by": ["product", "semantic", "keyword"],  // 命中的召回通道
      "source_ids": ["CVE-2021-44228"],
      "sources": [{"source": "nvd", "source_id": "CVE-2021-44228"}],
      "ref_urls": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
      "description": "…",
      "poc": {                              // PoC 信号，派生自源侧标记与引用链接，见 §6.10
        "available": true,
        "confidence": "source",             // source（源官方标记） | heuristic（链接特征） | none
        "evidence": ["nvd:references[].tags=Exploit", "ref:www.exploit-db.com"],
        "urls": ["https://www.exploit-db.com/exploits/50592"],
        "summary": ""                       // 库内无 PoC 正文时为空串，不编造
      }
    }
  ],
  "total": 3,                       // 命中条目总数（可能被 pool 上限截断，见 pool_truncated）
  "returned": 3,                   // 实际返回条数（≤ 20）
  "reason": "ok",                  // 见 §6.8 的 reason 分类
  "message": ""                    // reason ≠ ok 时的中文说明
}
```

`_meta`（由 `internal/mcp/jsonrpc.go:342` `mergeMetaEnhancement` 注入）沿用既有三键 `enhancement_status` / `degraded` / `degraded_reason`，**新增两键**：

| `_meta` 键 | 含义 |
| --- | --- |
| `reason` | 与顶层 `reason` 同步（`ok` / `product_unresolved` / `no_match_for_product` / `version_not_affected` / `ambiguous_product`） |
| `pool_truncated` | 候选池是否因上限被截断（true 时 `total` 是下界，不是精确总数） |

`items[].poc` 恒存在（见 §6.10）：`available` 为布尔，`confidence` 三态，`evidence` / `urls` 缺省时为空数组，`summary` 无内容时为空串。**不存在 PoC 信号时 `available=false`、`confidence="none"`、`evidence=[]`、`urls=[]`、`summary=""`** —— 不省略字段，避免调用方猜语义。

---

## 6. 检索管线

### 6.1 总览

```go
// internal/search/precision.go（新增）
func (s *Service) SearchPrecision(ctx context.Context, q PrecisionQuery) (PrecisionResult, error)
```

```text
① 入参归一
      ↓
② 产品解析 ──→ 解析失败/歧义 ──→ 返回空（reason=product_unresolved / ambiguous_product）
      ↓ 命中产品集合 P
③ 硬范围召回 S（SQL：affected_products ⋈ vulnerabilities，按版本分档）
      ↓
④ 池内多路打分：关键词通道 + 语义通道 → RRF 融合
      ↓
⑤ 精排：cross-encoder 重排 → 截断 20
      ↓
⑥ S 为空时的范围外补充（≤3 条，强标注）
```

### 6.2 步骤①：入参归一

- 三个参数分别 `strings.TrimSpace`；全空 → 直接返回 `items=[]`、`reason=no_match_for_product`、`message="未提供任何检索条件"`（**不**退化为"返回最近更新"）。
- `keyword` 按空白分词，沿用 `internal/search/keyword.go:26-43` 的既有分词口径（逐词 AND 子串匹配，中文整串算一词）；空词直接剔除。
- 语义/重排的 query 文本沿用 `internal/search/semantic.go:147` `semanticQueryText` 的拼装口径：`software_name` + `version` + `keyword`（版本仅在软件名非空时拼入）。

### 6.3 步骤②：产品解析（圈定硬范围）

三级命中，逐级放宽，**命中即停**：

| 级 | 判据 | 实现 | 说明 |
| --- | --- | --- | --- |
| L1 | 精确别名 | `product_aliases.alias_norm = domain.NormalizeAlias(software_name)` | 复用 `internal/search/service.go:657` `resolveProductScope` 的既有别名路径 |
| L2 | 归一产品名 | `affected_products.product = domain.NormalizeProduct(software_name)` | 同上 |
| L3 | 模糊（pg_trgm） | `affected_products.product % software_name` 或别名表的 trgm 相似度 | **新增**；现有实现只有精确匹配（`internal/search/service.go:723` `candidateProducts`） |

L3 的安全阀（两条都满足才采纳）：

1. 相似度阈值：最高分 ≥ **0.60**（`pg_trgm.similarity`）；
2. 歧义否决：最高分与次高分之差 ≥ **0.10**；否则视为多个产品都可能匹配 → **不采纳**，返回 `reason=ambiguous_product`。

未命中任何一级 → 返回空，`reason=product_unresolved`，`message="软件 {software_name} 未收录于漏洞库，无法确定受影响范围"`。

**排查线索（不是结果）**：未收录时，在 `message` 后附库内名称最接近的 3 个候选产品名，标注"候选，建议核对"，用于区分"别名表没覆盖这个叫法"与"真的没收录"。这些候选**不进入 `items`**。

L3 采纳时，`items[].scope` 保持 `in_scope`，但 `_meta` 追加 `product_match=trigram`，让调用方知道这是模糊匹配来的范围。

### 6.4 步骤③：版本判定与硬范围召回

复用 `internal/version/match.go:155` `Match` 与 `internal/search/service.go:622` `versionKindRank`（exact=3 > range=2 > unknown=1）：

- 查询版本为空或不可解析 → `keepAll=true`，不做版本过滤（`scope.keepAll` 语义一致）；
- `KindNone`（确定不受影响）→ **过滤掉**；
- `KindExact` / `KindRange` → 保留，档位记入结果项的 `version_match`；
- `KindUnknown`（信息不足）→ **保留**（C7：漏报 > 多报），档位记 `unknown`。

硬范围 SQL 形态（复用 `internal/search/service.go:916` `buildSearchQuery` 的 hits CTE 思路）：

```sql
WITH scope AS (
    SELECT DISTINCT ap.vulnerability_id
    FROM affected_products ap
    WHERE (ap.vendor, ap.product) IN (...解析出的产品配对...)
)
SELECT v.id, v.primary_id, v.title, v.severity, v.cvss_v3_score,
       v.published_at, v.status, v.description,
       -- 版本分档
       CASE ... END AS version_rank
FROM vulnerabilities v
JOIN scope s ON s.vulnerability_id = v.id
WHERE v.status = 'active'          -- C5
  AND ( $1 = ''  OR 版本判定不过滤 )
ORDER BY v.published_at DESC NULLS LAST, v.cvss_v3_score DESC NULLS LAST
LIMIT $pool_limit                   -- 默认 500，见 §6.4.1
```

#### 6.4.1 候选池上限

单个产品（如 log4j、spring）关联的漏洞可达数百至上千条，全部灌进语义与重排阶段会拖慢单次调用（重排 3s 超时 + 512 字文档构造）。因此：

- 候选池上限 `pool_limit = 500`，按 `published_at DESC, cvss_v3_score DESC` 取前 500；
- 命中总数 > 500 时置 `_meta.pool_truncated=true`，且 `total` 记为"≥500"的下界（C6：不静默丢）；
- 池内排序依赖 `published_at`——这是"漏洞登记"口径的落地：**新登记的漏洞优先进入池子**。

#### 6.4.2 关键词通道的作用域

关键词过滤**在范围内做**（§4.2 方案 A），但不作为硬性门槛：

- `keyword` 为空 → 该通道不参与，条目全部保留，命中标记不含 `keyword`；
- `keyword` 非空 → 计算每条的**词覆盖率**（命中词数 / 总词数），作为 RRF 之外的辅助信号：
  - 覆盖率 = 100% 的条目记为"关键词完全命中"；
  - 覆盖率 < 100% 的条目**保留**（向量语义可能覆盖了文字没写明的部分），但排序靠后。

> 这样处理的理由：漏洞描述常与用户措辞不同（用户写"反序列化漏洞"，库里写"deserialization of untrusted data"），纯 AND 过滤会漏；纯不过滤又会让"无关漏洞"混进前几条。覆盖率作为排序信号而非门槛，是这两者之间的折中。

### 6.5 步骤④：多路打分与 RRF 融合

通道定义：

| 通道 | 产出 | 规模 |
| --- | --- | --- |
| `product` | 硬范围集合 S 本身，按 `published_at DESC` 排名 | ≤ 500 |
| `keyword` | S 内按覆盖率命中的条目，按覆盖率 DESC、`published_at DESC` 排名 | ≤ 500 |
| `semantic` | S 内向量余弦 top-K | 50（`semanticTopK`） |

向量通道 SQL（在池内做，池小所以代价可控）：

```sql
SELECT id, (embedding <=> $1::vector) AS sim
FROM vulnerabilities
WHERE id IN (...池内 id...) AND embedding IS NOT NULL AND status='active'
ORDER BY sim DESC
LIMIT 50
```

融合公式（标准 RRF，`k = 60`）：

```text
rrf_score(d) = Σ_{c ∈ 命中通道}  1 / (60 + rank_c(d))
```

`rank_c` 为该条目在通道 c 中的名次（1 起）。**通道缺失是正常的**（如向量服务未配置）——缺失即不贡献该项，而不是记 0 分惩罚。

RRF 之后的排序键见 §6.7。

### 6.6 步骤⑤：重排精排与截断

- 输入：RRF 融合后的前 50 条（与 `semanticTopK` 同量级，避免重排请求过大）；
- query：`semanticQueryText`（软件名 + 版本 + keyword）；
- document：沿用 `internal/search/rerank.go:149` `rerankDocument` 的拼装（`title + "\n" + description`，截断 512 字符），**追加命中的受影响产品名**：

  ```text
  {title}
  {description(≤512)}
  受影响产品：{vendor} {product} {version_range_raw}
  ```

- 调用 `internal/rerank` 的 OpenAI 风格 `/v1/rerank`，超时 3s（C3）；
- 失败/未配置 → **降级**：跳过本步，保留 RRF 排序，`_meta.degraded=true`、`degraded_reason=rerank_not_configured` / `rerank_failed`；
- 重排分条数不匹配 → 同上降级（沿用 `internal/search/rerank.go:61` `applyRerank` 的既有降级口径）。

**范围外补充（仅当 S 为空时）**：

- 触发条件：硬范围 S 为空（即该产品关联的漏洞数为 0）；
- 允许在全库做一次语义 + 重排，取**重排分 ≥ 0.8 且语义相似度 ≥ 0.75** 的条目，最多 **3** 条；
- 这些条目的 `scope` 标 `out_of_scope_supplement`，`version_match` 标 `unknown`；
- `_meta.scope_supplemented=true`，顶层 `message` 追加"以下条目未在库中登记该产品，仅作线索提供"。

> 这一条是为了兜住"漏洞入库时没关联 affected_products"的数据质量缺口——它不会让常规路径变松（S 非空时永远不触发），也不会把别的软件的漏洞伪装成该软件的漏洞（显式标注 + 数量上限 3）。

### 6.7 排序键（最终顺序）

在 RRF 融合之后，按以下键**逐级比较**，全部相等时按 `primary_id ASC` 收敛，保证结果顺序稳定可复现：

| 序 | 键 | 规则 | 备注 |
| --- | --- | --- | --- |
| 1 | `rerank_score` | 降序 | 重排未启用/失败时**跳过此键**，不参与比较 |
| 2 | `rrf_score` | 降序 | 多路同时命中的条目靠前 |
| 3 | `version_rank` | exact(3) > range(2) > unknown(1) | 复用 `versionKindRank` |
| 4 | `cvss_v3_score` | 降序，NULL 垫底 | |
| 5 | `published_at` | 降序，NULL 垫底 | "漏洞登记"口径：新登记优先 |
| 6 | `primary_id` | 升序 | 稳定兜底 |

关键词覆盖率作为 **rrf_score 之后的次级信号**（插在键 2 与键 3 之间）：覆盖率 DESC。

**PoC 提升规则（条件生效）**：PoC 可利用性**不进入默认排序键**。理由：PoC 存在不等于危害更大，若把它排在 CVSS 之前，"有 PoC 的中危"会压过"没有 PoC 的 RCE"，那就违背了"最符合"的目标。规则如下：

| 条件 | 行为 |
| --- | --- |
| `keyword` 中出现可利用性意图词（`poc`、`exploit`、`exploitable`、`可利用`、`利用链`、`复现`、`利用代码`，大小写不敏感） | 在键 2（`rrf_score`）与键 3 之间插入一个次级信号：`poc.available` 为 true 者优先；`confidence=source` 优于 `heuristic` |
| 未出现上述意图词 | **不参与排序**，仅在结果项里如实展示 |

即：调用方明确在问"有没有可利用的 PoC"时，PoC 才影响顺序；否则它只是一个附带的属性。

最终截断 **20 条**（G3）。`total` 记命中条目数（受 `pool_limit` 影响时为下界），`returned` 记实际返回条数。

### 6.8 空结果与 `reason` 分类

所有空结果的 `items` 均为 `[]`，靠 `reason` 区分：

| `reason` | 触发条件 | `message` 示例 |
| --- | --- | --- |
| `ok` | 有结果 | 空串 |
| `no_match_for_product` | 产品解析成功，但该产品无关联漏洞 | "软件 {name} 在漏洞库中暂无收录的漏洞" |
| `version_not_affected` | 产品有关联漏洞，但版本判定全部为 `KindNone` | "软件 {name} 的已知漏洞均不涉及版本 {version}" |
| `product_unresolved` | 三级产品解析全部落空 | "软件 {name} 未收录于漏洞库，无法确定受影响范围"（附 3 个候选名） |
| `ambiguous_product` | L3 模糊匹配歧义（最高分与次分差 < 0.10） | "软件 {name} 匹配到多个候选产品，请给出更精确的名称"（列出候选） |
| `no_match_for_product` | 三项参数全空 | "未提供任何检索条件" |

> `version_not_affected` 与 `no_match_for_product` 的区分：前者要求"产品在库、且版本被明确排除"，后者是"产品下压根没有漏洞条目"。

### 6.9 降级矩阵

| 故障 | 行为 | `_meta.degraded` | `degraded_reason` |
| --- | --- | --- | --- |
| 语义服务未配置 | 跳过 `semantic` 通道，保留产品 + 关键词通道 | true | `embedding_not_configured` |
| 语义服务调用失败/超时 | 同上 | true | `embedding_failed` |
| 向量回填未完成 | 同上，并在 `message` 提示"向量索引重建中" | true | `embedding_rebuilding` |
| 重排服务未配置 | 跳过精排，保留 RRF 排序 | true | `rerank_not_configured` |
| 重排服务失败/超时 | 同上 | true | `rerank_failed` |
| 上述任一 | **不影响返回**：照常返回结果，只是排序退化 | — | — |

**降级不失败**是本设计的硬性要求：向量/重排是锦上添花，结构化召回必须始终可用。

### 6.10 PoC 派生（池内，只读不改库）

#### 6.10.1 为什么需要"派生"而不是"加字段"

`vulnerabilities` 表**没有 PoC 相关列**（`internal/store/migrations/0002_vulnerabilities.sql` 的列清单里只有 `title` / `description` / `severity` / `cvss_*` / `published_at` / `ref_urls` 等），ETL 也没有把源侧的 PoC 标记映射成结构化字段。但**信号本身一直存在**——`vulnerability_sources.raw`（JSONB，保存各来源的原始记录）里带着源侧的 PoC 标记。因此本轮**不做 DDL、不改 ETL**，改为在检索层**从 raw 派生**。

#### 6.10.2 信号来源与判据

派生按两级证据判定，**先权威、后启发式**：

| 级 | 判据 | 信号位置 | `confidence` |
| --- | --- | --- | --- |
| 权威（source） | 源官方标记 | `nvd`：`raw.references[].tags` 含 `Exploit`；`cvelistv5`：`raw.containers.cna[].references[].tags` / `raw.containers.adp[].references[].tags` 含 `exploit`；`osv`：`raw.references[].type` = `exploit`；`avd`：`raw.status` 含 PoC 标记 | `source` |
| 启发式（heuristic） | 引用链接的域名/路径特征 | `ref_urls` 命中 `exploit-db.com`、`packetstormsecurity.*`、`seebug.org`、`vulners.com`、GitHub 上的 `poc` / `exploit` 路径 | `heuristic` |
| 无 | 都不命中 | — | `none`（`available=false`） |

权威级命中时**不再**因启发式重复计证据；`evidence` 记录判据来源，形如 `nvd:references[].tags=Exploit`、`ref:www.exploit-db.com`；`urls` 收录被判定为 PoC 链接的地址。

> 实测（真实库 68.1 万条漏洞，2026-12-06）：NVD `Exploit` 标签命中 7,540 条漏洞；cvelistv5 抽样 5000 条来源记录中 9.1%（cna）/ 7.8%（adp）含 `exploit` 标签；OSV 与 AVD 这两批数据里**没有**可用标记（全为 ADVISORY / status 近乎全空）；四来源去重后 **55,884 条（8.2%）** 带权威 PoC 信号。`ref_urls` 域名特征另覆盖约 2.5 万条（3.7%）。

#### 6.10.3 「PoC 说明」的边界

**库内没有 PoC 正文**。抽样 2 万条漏洞的 `description`：含 `PoC` / `proof of concept` / `exploit code` 的仅 8 条、含代码块标记的仅 16 条——描述正文并不是 PoC 所在处。因此：

- `summary` 只在描述确实含 PoC 小节时给片段（上限 600 字符），**大多数条目为空串**；
- **宁可空着，也不编**——空串表示"库内没有可用正文"，不是"没有 PoC"（`available` 才是那个字段）；
- 要真正的官方 PoC 正文只能抓 `ref_urls` 指向的外部站点（exploit-db / GitHub），涉及网络抓取、内容稳定性与站点条款，**本轮不做**（N6）。

#### 6.10.4 性能：只在候选池内派生

全库 JSONB 展开很慢（实测单次统计 > 60s），因此**派生只作用于候选池（§6.4.1，上限 500 条）**：先按池内 id 取 `vulnerability_sources.raw` 与 `ref_urls`，再在内存里判定。池内 500 条的展开是毫秒级，不影响整体延迟。

#### 6.10.5 与排序的关系

PoC **不进入默认排序键**，仅在 `keyword` 表达可利用性意图时作为次级信号提升（见 §6.7 的"PoC 提升规则"）。

#### 6.10.6 明确不做的事

- 不抓外链补 PoC 正文（N6）；
- 不做 ETL 结构化落列（`poc_available` / `poc_confidence` / `poc_refs`）——那需要 DDL + 迁移 + `docs/db/*.sql` 且需用户审核，作为**后续轮**议题（U4）；
- 不因 PoC 信号把条目拉进结果——**范围判定优先级高于一切**，PoC 只影响顺序，不影响"是否属于该软件"。

---

## 7. 代码改动清单

| 文件 | 改动 | 动作 |
| --- | --- | --- |
| `internal/search/precision.go` | 新增 `PrecisionQuery` / `PrecisionResult` / `PrecisionItem` 类型与 `Service.SearchPrecision` | 新增 |
| `internal/search/precision.go` | 新增 `resolvePrecisionProduct`（三级解析 + 相似度阈值 + 歧义否决 + 候选名列举） | 新增 |
| `internal/search/precision.go` | 新增 `buildScopeQuery`（硬范围 SQL + 版本分档 + 池上限） | 新增 |
| `internal/search/precision.go` | 新增 `rrfScore`（三通道排名融合）、`orderPrecisionItems`（§6.7 排序键） | 新增 |
| `internal/search/poc.go` | 新增 PoC 派生：`derivePoC(poolIDs)`、`pocEvidence`（源标记）、`pocFromRefURLs`（链接特征）、`pocSummaryFromDescription`（≤600 字符） | 新增 |
| `internal/search/semantic.go` | 抽出池内向量召回 `semanticSearchInPool(ctx, poolIDs, query, k)`；**`applySemanticEnhancement` 保持原样不动**（HTTP API 仍用它） | 抽取 + 新增 |
| `internal/search/rerank.go` | 新增池级重排 `rerankPool(ctx, query, docs)`；**`applyRerank` 保持原样** | 抽取 + 新增 |
| `internal/search/service.go` | `resolveProductScope` 增加 L3 模糊分支时**仅供新管线调用**（新增私有方法，不改原方法语义） | 改动（隔离） |
| `internal/mcp/tools.go` | `searchInputSchema` 改为三参数；`searchOutputSchema` 增 `returned` / `reason` / `message` 与条目新字段（含 `poc`）；`toolDefinitions()` 删除 `get_vulnerability`；新增 `get_vulnerability` 相关常量清理 | 改动 |
| `internal/mcp/tools.go` | 新增 `precisionQueryFromArgs`（替代 `searchQueryFromArgs`） | 新增 |
| `internal/mcp/jsonrpc.go` | `executeTool` 改调 `SearchPrecision`；删除 `ToolGetVulnerability` 分支；`mergeMetaEnhancement` 增 `reason` / `pool_truncated` 两键 | 改动 |
| `internal/mcp/*_test.go` | 工具清单断言、参数校验断言更新 | 改动 |
| `internal/search/*_test.go` | 新管线单测（见 §9） | 新增 |

**不改动**：`internal/api/handlers_search.go`（HTTP API）、`internal/api` 路由、Web 前端、`internal/version/`、`internal/rerank/`、数据库结构与 ETL。

---

## 8. 不受影响的部分（明确边界）

1. **HTTP 检索 API**：`internal/api/handlers_search.go:173` `mergeSearchQuery` → `search.ParseQuery` 的全参数链路原样保留，前端检索页的分页、排序、来源过滤、按 ID 精确检索、withdrawn 展示都不受影响。
2. **Web 前端**：不涉及。
3. **ETL 与漏洞库表结构**：不涉及，无迁移、无 `docs/db/*.sql`（C8）。PoC 派生只**读** `vulnerability_sources.raw` 与 `ref_urls`，不写库、不改 ETL。
4. **`internal/version/match.go`**：判定语义与常量一字不改，新管线只调用。
5. **`internal/rerank`**：客户端实现不改，新管线只调用。

---

## 9. 测试方案

### 9.1 单元测试（`internal/search/precision_test.go`）

| 用例 | 期望 |
| --- | --- |
| 三项参数全空 | `items=[]`、`reason=no_match_for_product`，**不返回任何条目** |
| 软件名未收录 | `items=[]`、`reason=product_unresolved`、`message` 含"未收录" |
| 软件名别名可解析（L1） | 命中该产品的漏洞 |
| 仅归一产品名可解析（L2） | 同上 |
| 模糊命中且唯一（L3） | 命中；`_meta.product_match=trigram` |
| 模糊歧义（两个相似产品） | `items=[]`、`reason=ambiguous_product` |
| 版本精确命中 | `version_match=exact`，且排在 `range` 之前 |
| 版本明确不受影响 | 该条被过滤；全被过滤时 `reason=version_not_affected` |
| 版本不可解析（`1.x`） | 不过滤，`version_match=unknown` |
| 关键词完全命中 vs 部分命中 | 完全命中排前；部分命中保留 |
| 池超限（产品漏洞 > 500） | `returned ≤ 20`、`_meta.pool_truncated=true` |
| 结果条数 | 任何输入下 `len(items) ≤ 20` |
| 排序稳定性 | 同输入两次调用顺序完全一致 |
| 语义未配置 | `degraded=true`、`degraded_reason=embedding_not_configured`，**仍有结果** |
| 重排未配置 | `degraded=true`、`degraded_reason=rerank_not_configured`，排序退化为 RRF |
| 范围外补充 | 仅在 S 为空时触发，`scope=out_of_scope_supplement` 且 ≤ 3 条 |
| PoC 派生（源标记） | 命中源侧标记的条目 `poc.available=true`、`confidence=source`，`evidence` 含判据（如 `nvd:references[].tags=Exploit`） |
| PoC 派生（链接特征） | 仅有 exploit 型外链的条目 `confidence=heuristic`，`urls` 非空 |
| PoC 无信号 | `available=false`、`confidence=none`、`evidence`/`urls`/`summary` 均为空 |
| PoC 不影响范围 | PoC 信号不改变条目的进出（范围判定优先级高于 PoC） |
| PoC 条件提升 | `keyword` 含"可利用/exploit/PoC"时 `poc.available=true` 者排序靠前；不含时不参与排序 |

### 9.2 MCP 层测试（`internal/mcp/`）

| 用例 | 期望 |
| --- | --- |
| `tools/list` | 只返回 1 个工具；`inputSchema.properties` 恰为 3 个键 |
| 传 `id` / `sort` / `page` 等旧参数 | `-32602 invalid params`（`additionalProperties=false`） |
| 传三参数 | 正常返回，`items` 字段符合 §5.3（含恒存在的 `poc` 对象） |
| `get_vulnerability` 调用 | 未知工具错误 |

### 9.3 手工验收（真实库）

1. `software_name="log4j"`、`version="2.14.1"` → 首条应为 Log4Shell（CVE-2021-44228，`version_match=range`）。
2. `software_name="struts"`、`version="2.3.15"` → 首条应为 S2-061（RCE），而非 S2-045 等已修版本。
3. `software_name="不存在的软件xyz"` → 空结果 + "未收录"。
4. `keyword="反序列化"` + `software_name="fastjson"` → 结果集中在 fastjson 相关条目。
5. 关闭 embedding/rerank 配置 → 结果仍可用，`_meta.degraded=true`。
6. `software_name="struts"` + `keyword="可利用 PoC"` → 结果项带 `poc` 对象，且有 PoC 信号的条目排在前面；同一查询去掉"PoC"二字后，排序回到 §6.7 默认键。
7. 取一条命中 NVD `Exploit` 标签的漏洞（如 CVE-2021-44228）→ `poc.confidence=source`、`evidence` 含 `nvd:...tags=Exploit`。

---

## 10. 兼容性影响与迁移说明

**这是不兼容变更**（C1）：

| 变化 | 影响 | 迁移 |
| --- | --- | --- |
| `get_vulnerability` 下线 | 依赖该工具的客户端会收到"未知工具" | 用 `search_vulnerabilities` 的 `items[].sources` / `ref_urls` / `description` 获取详情 |
| 入参收窄为 3 个 | 传旧参数的调用直接失败（`-32602`） | 按下表改写 |
| 无分页 | 无法翻页取第 21 条以后 | 需要更多结果时用 `keyword` 收紧范围 |
| 无 `sort` | 无法指定排序 | 排序固定为 §6.7 的"最符合"顺序 |
| 无 `source` / `include_withdrawn` | 无法按来源过滤 / 包含已撤回条目 | 结果项带 `sources`，来源过滤在调用方做 |

参数改写对照：

| 旧参数 | 新写法 |
| --- | --- |
| `id=CVE-2021-44228` | `software_name="log4j"` + `keyword="CVE-2021-44228"` |
| `source="nvd"` | 无对应参数；用 `items[].sources[].source` 过滤 |
| `sort="cvss"` | 无对应参数；排序固定 |
| `page` / `page_size` | 无对应参数；返回上限 20 |
| `include_withdrawn=true` | 无对应参数；默认只返回 active |
| `enable_semantic=false` | 无对应参数；向量自动启用，不可用时自动降级 |

---

## 11. 文档同步

- `CHANGELOG.md`：新增 `### v0.10.0  2026-12-06` 段落，写明 MCP 工具面变更、检索管线升级、迁移说明。
- `README.md`：更新 MCP 工具清单与参数说明（若 README 收录了 MCP 用法）。
- `docs/superpowers/specs/2026-12-06-diting-mcp-search-rules-design.md`：本文件。
- 实施计划：`docs/superpowers/plans/2026-12-06-diting-mcp-search-rules.md`（评审通过后编写）。

---

## 12. 风险与未决

| 项 | 说明 | 处置 |
| --- | --- | --- |
| R1：`pool_limit=500` 可能截断目标产品的真实全量 | 大产品（log4j、spring）漏洞数可达上千 | 已用 `_meta.pool_truncated` 显式暴露（C6）；后续可按需调大或改为"按版本/关键词优先取全量" |
| R2：L3 模糊匹配可能把相似产品划进范围 | 如 `struts` / `s-trust` | 相似度阈值 0.60 + 歧义差 0.10 双安全阀；宁可返回空也不划错范围 |
| R3：重排服务是外部依赖，可能不稳定 | 网络/超时 | 降级不失败（§6.9）；3s 超时沿用既有配置 |
| R4：单次调用延迟上升 | 多阶段（产品 SQL + 池内向量 + 重排） | 池上限 500、向量 top-50、重排文档截断 512 字；重排未配置时总耗时只有两次 SQL |
| R5：工具面不兼容会让旧客户端直接失败 | 见 §10 | 变更日志与 README 明确迁移；本项目为单机自用工具，破兼容成本可接受（**待用户确认**） |
| R6：PoC 派生依赖各源 `raw` 的 JSON 结构 | 上游 JSON schema 变化会导致标记读不到（退化为 `none`，不影响其他字段） | 判据解析全部走 `jsonb` 容错取值，读不到即降级为 `none`；源侧标记变化由 ETL 刷新 `raw` 后自然生效 |
| U1：「漏洞登记」口径 | 本设计取 `published_at`（收录/发布时间）+ `status='active'` | 若用户本意是入库时间 `created_at`，改 §6.7 键 5 与 §6.4.1 池排序即可 |
| U2：`_meta` 新键命名 | 用了 `reason` / `pool_truncated` | 待评审确认 |
| U3：范围外补充是否保留 | 默认开启、上限 3 条、强标注 | 待评审确认（关闭只需一个开关位） |
| U4：PoC 派生 vs ETL 结构化落列 | 本轮只做检索层派生（零 DDL）；落列（`poc_available` / `poc_confidence` / `poc_refs`）更可靠但需迁移 | 待评审确认是否排入后续轮（需 DDL + `docs/db/*.sql` + 用户审核） |
| U5：PoC 正文是否外抓 | 本轮不抓（只给"有没有"+链接）；`summary` 多为空串 | 待评审确认（外抓涉及网络、稳定性与站点条款） |

---

## 13. 实现记录（2026-12-06）

本设计已落地实现，对应实施计划 `docs/superpowers/plans/2026-12-06-diting-mcp-search-rules.md`。

### 13.1 代码落点

| 文件 | 变更 |
| --- | --- |
| `internal/search/precision.go`（新增） | 检索管线主体：`SearchPrecision`、产品解析（L1/L2/L3）、候选池、RRF 融合、排序、重排、范围外补充、结论分类 |
| `internal/search/poc.go`（新增） | PoC 派生：`derivePoC`、`pocEvidenceFromRaw`、`pocURLHit`、`pocSummaryFromDescription`、`containsExploitIntent` |
| `internal/search/service.go` | `resolveProductScope` 拆出 `scopeFromCandidates`（新旧路径共用版本判定，REST 行为不变） |
| `internal/search/semantic.go` | 新增 `semanticSearchInPool`（语义召回限定在候选池内） |
| `internal/mcp/tools.go` | 工具面收敛为 `search_vulnerabilities`（三参数）、输出契约（items + poc + reason 等）、参数校验改为封闭集合 |
| `internal/mcp/jsonrpc.go` | `executeTool` 只保留检索分支；`toolResult` 支持 `_meta` 扩展键 |
| `internal/mcp/meta.go` | 新增 `com.diting/reason`、`com.diting/pool-truncated`、`com.diting/product-match` |

### 13.2 与设计的偏差

| 项 | 设计 | 实际 | 原因 |
| --- | --- | --- | --- |
| 模糊候选 SQL | 直接对别名表 / 受影响产品表做相似度归并 | 先在子查询算相似度，外层按产品名 `GROUP BY` 归并 | 直接在 `GROUP BY` 里用 `similarity(alias_norm, …)` 会被 PostgreSQL 拒绝（`must appear in the GROUP BY clause`） |
| PoC 取源 | 按漏洞主键批量取 | 按 `primary_id` 关联 `vulnerability_sources` 取 | `vulnerability_sources.vulnerability_id` 是内部 UUID，传主键会报 `invalid input syntax for type uuid` |
| 参数校验 | 忽略表外参数 | 表外参数直接报错 | 与 `additionalProperties=false` 保持一致，避免 Agent 误以为分页生效 |
| 版本号 | §11 原写 v0.9.0 | v0.10.0 | 属于新增完整功能，按仓库规则升次版本号 |

### 13.3 真库验收（68.1 万条漏洞）

| 查询 | 结论 | 结果 |
| --- | --- | --- |
| `nginx` + `1.5` | `ok` | 279ms，命中 86 条，返回 20 条，版本档位 `range`，产品命中级别 `alias` |
| `nginx`（不带版本） | `ok` | 73ms，命中 86 条，版本档位 `unknown` |
| `Apache Struts` | `ok` | 78ms，命中 45 条 |
| 关键词 `overflow` | `ok` | 3.1s，候选池被截断（`pool_truncated=true`），命中条目 PoC 置信度 `source` |
| `完全不存在的软件xyz` | `product_unresolved` | 74ms，条目为空并说明「未收录于漏洞库」 |

向量服务未配置时管线自动降级（`degraded=true`，原因 `embedding_not_configured`），检索结果照常返回。
