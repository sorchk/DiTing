# cvelistV5 数据源说明

cvelistV5 是 CVE 项目的权威公开仓库，谛听用它拿 CVE 记录本体（标题、描述、CVSS、CWE、受影响产品）。

## 清单接口

```
GET https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json
```

实测（2026-12-04）：HTTP 200，**25,040,175 字节（约 25MB）**，顶层是 **JSON 数组**，长度约 3694 个批次。

每个批次对象：

```json
{
  "fetchTime": "2026-12-04T08:36:03.580Z",
  "numberOfChanges": 19,
  "new":    [ { "cveId": "...", "cveOrgLink": "...", "githubLink": "...", "dateUpdated": "..." } ],
  "updated":[ { "cveId": "...", "cveOrgLink": "...", "githubLink": "...", "dateUpdated": "..." } ],
  "error":  []
}
```

条目里的 `githubLink` 就是该 CVE 记录的直链（例：`https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/120xxx/CVE-2026-120376.json`）——**直接用它，不要自己拼目录规则**。

## 增量窗口

- 清单是**变更记录集合**，不是待办队列：上游只保留滚动 30 天窗口。
- 适配器用 `dateUpdated` 与本地水位线比较，**水位线含等号**（`>=`）—— 同毫秒并列的条目会被整片漏掉。
- 零水位线（首次同步）→ 取窗口内**全部**条目，不做差集。
- 水位线推进到**本轮实际选中的条目的最大 `dateUpdated`**（不是 `max+ε`，否则边界条目会永久漏抓）。
- 失败隔离：单条抓取失败只跳过该条，失败 ID 记进 `failed_ids`，**下一轮无条件重试**。
- `ETag` / `If-None-Match` 优先，回落 `Last-Modified` / `If-Modified-Since`；**不用 GitHub blob SHA 冒充 sha256**。
- 命中 304 时：**只重试上一轮失败的条目**，已成功的条目不再重复下载（否则每轮都要重下十万级记录）。

## 全量导入

历史 CVE 不在 30 天窗口里，需要单独走全量通道：

```
diting import cvelistv5 --archive <本地 zip 路径>
diting import cvelistv5 --url <GitHub Releases 资产地址>
```

不带参数时自动从 GitHub Releases API 找 `*_all_CVEs_at_midnight.zip.zip`。

- 产物是**双层 zip**（外层装内层），实现里已处理。
- 可重入、可中断：中断后重跑不会重复写、不会留半截数据。
- 代价：约 685MB 压缩包、解开后约 1.4GB、约 35 万条记录。

## 字段映射

| cvelistV5 | 谛听字段 |
| --- | --- |
| `cveMetadata.state` | `status`：`REJECTED` → `rejected`，`PUBLISHED` → `active` |
| `containers.cna.title` | `title`（缺失时回落 ADP 的 title） |
| `containers.cna.descriptions[lang=en].value` | `description` |
| `containers.cna.metrics[].cvssV3_1` | `cvss_v3_score` / `cvss_v3_vector` |
| `containers.cna.metrics[].cvssV3_0` | 同上（V3_1 缺失时） |
| `containers.cna.metrics[].cvssV4_0` | `cvss_v4_score` / `cvss_v4_vector`，**并补写 severity** |
| `containers.cna.problemTypes[].descriptions[].description` | `cwe_ids`（`CWE-xxx` 形态） |
| `containers.cna.references[].url` | `ref_urls` |
| `containers.cna.affected[]` | `affected_products` |

### 细节

- **`baseSeverity` 是大写**（`HIGH` / `CRITICAL`…），入库前统一经 `domain.NormalizeSeverity` 归一。
- **`defaultStatus` 是三态**：`affected` / `unaffected` / `unknown`：
  - `default=affected` 但 `versions[]` 里没有 `affected` 条目 → 该产品**整条不产出**（不是"全部版本受影响"，而是"没有任何版本被标记为受影响"）；
  - `default=unaffected` 但 `versions[]` 为空 → **不产出**受影响记录；
  - `default=unknown` → 按 `versions[]` 里的显式条目处理。
- **版本比较前缀**：`versions[].version` 里可能带比较前缀（如 `>= 8.0.0, < 8.10.2`），解析器需要拆开处理。
- **`lessThan: "*"`** 表示"没有上界"，不能当成具体版本写进 `version_end`（否则会污染 `affected_products` 的唯一键 `version_range_raw`）。
- **厂商名**：CNA 与 ADP 的写法可能不同（实测 `Pure Storage` vs `purestorage`），统一走 `domain.NormalizeVendor` 归一，避免同一产品拆成多行。
