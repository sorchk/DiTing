# NVD 数据源说明

NVD（美国国家漏洞数据库）通过 API 2.0 提供结构化漏洞数据，是谛听三个自动来源里字段最规范的一个。

## 接口

```
GET https://services.nvd.nist.gov/rest/json/cves/2.0
```

| 参数 | 说明 |
| --- | --- |
| `lastModStartDate` | 增量窗口起点（ISO 8601，含端点） |
| `lastModEndDate` | 增量窗口终点（ISO 8601，含端点） |
| `startIndex` | 分页偏移，默认 0 |
| `resultsPerPage` | 每页条数，上限 2000，默认 2000 |
| `apiKey` | API Key，可选（配置 `ETL_NVD_API_KEY`） |

**参数名必须精确**：`lastModStartDate` / `lastModEndDate`。写错不会返回空结果，而是返回 **HTTP 404**，且响应头 `message: Invalid parameter`。适配器把这种响应识别为独立的参数错误并直接报错，**不会静默当成"这一轮没有数据"**——静默空批会让增量同步看起来正常、实际上一条都没抓到。

## 增量窗口

- 单次请求的时间跨度上限是 **120 天**。超过会被拒绝，所以适配器把一次 `Fetch` 限制为一个窗口，窗口之间**首尾重叠无缝**（下一窗起点 = 本窗终点）。
- 首次全量从最早可用日期（1999-01-01）开始逐窗回溯。
- 窗口循环由 ETL 管线驱动：每轮 `Fetch` → 逐条入库 → **立即持久化游标**，中断只丢一个窗口。

## 限速与重试

- 公开接口限速 **5 次 / 30 秒**，带 API Key 时额度更高。
- 遇到 `429` / `503` / `5xx` 时按 `Retry-After` 退避（支持整数秒与 HTTP 日期两种格式），缺失时用指数退避。
- **读响应体失败**（连接被重置、网络抖动、客户端空闲超时）说明这一页**没拿到**，会退避后重发同一个请求；重试耗尽才报错。原先读体失败直接判死，会让整轮同步白跑（前面的窗口都白抓了）。
- **响应体超过 64MB 上限**时会自动把分页减半（下限 200）后重试同一页：这一页的记录太密时只有分页调小才抓得完，不会把这一轮同步判死。
- 单条记录解析失败只跳过该条并计入 `failed_ids`，不会中断整页。

## 超时

- 抓取用的 HTTP 客户端是「**空闲读超时**」语义（见 `internal/settings` 的 `NewBulkHTTPClient`）：连续 `ETL_HTTP_TIMEOUT`（默认 `60s`）没收到任何响应数据才判定为卡死。
- NVD 单页 JSON 可达数十 MB，整体超时（`http.Client.Timeout`）一刀切会把**慢速但稳定**的下载判死，报 `context deadline exceeded (Client.Timeout or context cancellation while reading body)`。因此抓取侧另设 5 分钟响应头超时与 60 分钟整体上限兜底。

## 字段映射

| NVD 字段 | 谛听字段 |
| --- | --- |
| `vulnerabilities[].cve.id` | `primary_id`（经 `NormalizePrimaryID` 归一） |
| `vulnerabilities[].cve.published` | `published_at` |
| `vulnerabilities[].cve.lastModified` | `modified_at` |
| `vulnerabilities[].cve.vulnStatus` | `status`：`Rejected` → `rejected`，其余 → `active` |
| `vulnerabilities[].cve.descriptions[lang=en]` | `description` |
| `vulnerabilities[].cve.metrics.cvssMetricV31[].cvssData` | `cvss_v3_score` / `cvss_v3_vector` |
| `vulnerabilities[].cve.metrics.cvssMetricV30[]` / `V40[]` / `V2[]` | 同上（按 V31 > V30 > V40 > V2 的优先级取一条） |
| `vulnerabilities[].cve.weaknesses[].description[].value` | `cwe_ids`（只接受 `CWE-\d+`） |
| `vulnerabilities[].cve.references[].url` | `ref_urls` |
| `vulnerabilities[].cve.configurations[].nodes[].cpeMatch[]` | `affected_products`（`range_kind=cpe`） |

### 细节

- **baseSeverity 的位置**：CVSS v3 的 `baseSeverity` 在 `cvssData` 里，**CVSS v2 的在 metric 层**（`cvssMetricV2[].baseSeverity`）。适配器两处都读。
- **CVSS 同源**：分数与向量必须来自同一条 metric，不允许混搭。
- **`"n/a"` 占位**：NVD 用字符串 `"n/a"` 表示"该产品受影响但版本未知"。适配器**跳过**这类条目（当作噪声），而不是把它写进版本区间。
- **`cpeMatch.vulnerable == false`** 表示该 CPE 不受影响，跳过。
- **节点 `negate == true`** 表示该子树被排除，跳过。
- **CPE 版本**：`criteria` 的第 5 段是版本，`versionStartIncluding` / `versionEndIncluding` 给出区间端点。
- **CWE 过滤**：`NVD-CWE-Other`、`NVD-CWE-noinfo` 这类不是 `CWE-\d+` 的值直接丢弃。

## 厂商字段

NVD 的厂商名写法与上游不完全一致（例如 `Pure Storage` 与 `purestorage` 混用），入库前统一走 `domain.NormalizeVendor` 归一（小写、去空白与分隔符），避免同一产品被拆成多行 `affected_products`。
