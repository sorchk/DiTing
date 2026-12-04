# cvelistV5 数据源

本文说明谛听从 [CVEProject/cvelistV5](https://github.com/CVEProject/cvelistV5) 导入漏洞的两种通道：
**增量通道**（定时同步，走 `internal/etl/adapters/cvelistv5`）与**全量通道**（一次性导入，走 `diting import cvelistv5`）。
两者最终落到**同一条入库通道**（`internal/etl/importer.go` → `upsertRecord`），因此可重入、可中断。

## 上游实测结构（2026-12-04 控制器 curl 实测）

| 项目 | 实测结论 |
| --- | --- |
| 增量清单路径 | `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json`（25,040,175 字节，200） |
| `cves/deltaLog.json` / `cves/deltaLog_prev.json` | **404** —— 上游没有"上一周期清单"文件，**不得**请求 |
| 清单顶层结构 | **JSON 数组**（实测 3694 个批次），不是对象 |
| 批次元素 | `{"fetchTime":"…","numberOfChanges":19,"new":[…],"updated":[…],"error":[]}`，`error` 恒为 `[]` |
| 条目元素 | `{"cveId":"CVE-2026-120376","cveOrgLink":"…","githubLink":"…","dateUpdated":"2026-12-04T08:28:44.538Z"}` —— 实测 82270 条目**每条都有** `githubLink` 与 `dateUpdated` |
| 时间窗口 | `dateUpdated` 最小 2026-11-04、最大 2026-12-04 ⇒ 上游只保留**约 30 天滚动窗口** |
| 记录文件目录规则 | `cves/<年份>/<编号去掉末3位>xxx/<CVE-ID>.json`（仅供交叉校验，**不得据此拼 URL**） |
| 全量归档 | GitHub Releases 每日发布：`YYYY-MM-DD_all_CVEs_at_midnight.zip.zip`（**双 .zip**，684.5 MB，约 35 万条）与 `YYYY-MM-DD_delta_CVEs_at_0800Z.zip`（0.7 MB） |
| Releases API | `GET https://api.github.com/repos/CVEProject/cvelistV5/releases?per_page=1` 可取资产 `browser_download_url` 与 `size` |
| `git/trees?recursive=1` | 实测 `truncated=true`（77310 条目不完整）⇒ **不得**用它枚举全量 |

## 增量通道（适配器）

清单路径固定为 `<BaseURL>/cves/deltaLog.json`，按 JSON 数组解析：

```go
type deltaBatch struct {
	FetchTime       string        `json:"fetchTime"`
	NumberOfChanges int           `json:"numberOfChanges"`
	New             []deltaEntry  `json:"new"`
	Updated         []deltaEntry  `json:"updated"`
	Error           []any         `json:"error"`
}

type deltaEntry struct {
	CVEID      string `json:"cveId"`
	CVEOrgLink string `json:"cveOrgLink"`
	GitHubLink string `json:"githubLink"`
	DateUpdated string `json:"dateUpdated"`
}
```

### 取记录地址

记录 URL **直接取条目自带的 `githubLink`**，适配器不拼任何路径。

### 水位线语义

* 游标 `Cursor.LastModified` = 已处理条目 `dateUpdated` 的最大值。
* 选取条件是 `dateUpdated >= cur.LastModified`（**含等号**）：同毫秒并列的条目必须一起取，
  否则用 `>` 会漏抓。
* **零水位线（首次运行）取窗口内全部条目** —— 不是"与上一周期清单做差集"（上游根本没有上一周期清单文件）。
* 水位线推进 = 本轮**所选**条目 `dateUpdated` 的最大值（**不抬到 max+ε**，抬了就永远漏同刻条目）。

### 失败隔离（防"毒丸"死锁）

* 单条记录获取/解析失败 ⇒ **跳过该条**，不中断整批。
* 失败 ID 写入 `Next.Extra["failed_ids"]`（JSON 数组），失败条目（含 `githubLink`）写入 `Next.Extra["failed_entries"]`，**下一轮无条件重试**。
* 本轮失败率超过阈值（默认 20%，`Adapter.MaxFailRatio`）才返回整批错误。
* 被跳过的条数经 `Next.Extra["skipped_count"]` 传给入库层。

### HTTP 纪律

* `http.Client` 必须设置 `Timeout`（默认 60s）；**禁止**直接使用无超时的 `http.DefaultClient`。
* 记录级并发上限默认 8（`Adapter.Concurrency`）。
* 单条记录失败重试 3 次，指数退避；404/410 不重试。
* 条件请求优先 `ETag` + `If-None-Match`，无 ETag 时用 `Last-Modified` + `If-Modified-Since`；
  **不得**把 GitHub blob SHA 当作 `sha256:` 校验值。
* 命中 304 时**只重试上一轮失败的条目**（`failed_ids` / `failed_entries`），已成功的条目不再重复下载 ——
  上游清单是**变更记录集合**（滚动 30 天窗口，实测量级 10 万条），不是待办队列；
  若把上一轮全部条目当待办重抓，稳态每轮都会重复下载上万条记录。
  `Next.Extra` 只做合并，绝不整体覆盖清空（失败集合必须跨轮保留）。

### 记录解析要点

| 主题 | 规则 |
| --- | --- |
| CVSS 优先级 | `cvssV3_1` > `cvssV3_0` > `cvssV4_0`；**只有 cvssV4_0 的记录也必须写 severity**（否则整批 severity=unknown） |
| severity | 取 `baseSeverity`，交 `domain.NormalizeSeverity` |
| `affected[].defaultStatus` | `affected` 且 `versions[]` 无对应条目 ⇒ **仍产出受影响行**（`range_kind=unknown`、`version_exact` 留空、`version_range_raw` 由 `domain.EnsureVersionRangeRaw` 兜底）；`unaffected` ⇒ 不产出（除非 `versions[]` 有 `status=affected`）；**缺失 ⇒ 保守按 unaffected** |
| `cveMetadata.state` | `status`：`REJECTED` → `rejected`，`PUBLISHED` → `active` |
| `versions[].version` | 内比较前缀**必须解析**（实测存在 `">= 8.0.0, < 8.10.2"`）：拆出 start/end 与 inclusive 标志；`lessThan="*"`（实测 22 例）⇒ **无上界**；整串比较表达式不得写进 `version_exact` / `version_range_raw`（会污染 `affected_products` 唯一键） |
| vendor | CNA 与 ADP 写法可能不同（实测 `"Pure Storage"` vs `"purestorage"`）⇒ 统一走 `domain.NormalizeVendor` |
| 标题 | `cna.title` 缺失时回退 ADP title（实测约 15% 的 CNA 无 title） |
| 描述 | `descriptions[]` 取 `lang=="en"` 的**纯文本**；HTML 在 `supportingMedia[]`，不要当描述正文 |
| CWE | `containers.cna.problemTypes[].descriptions[].description` 取 `CWE-xxx` 形态 |
| 参考链接 | `containers.cna.references[].url` → `ref_urls` |

## 全量通道（`diting import cvelistv5`）

```
diting import cvelistv5 [--archive <路径> | --url <资产地址>] [--timeout <时长>]
```

* `--archive`：读本地归档（注意上游资产是**双层 zip**：`*_all_CVEs_at_midnight.zip.zip`，解压后里面还有一个 zip）。
* `--url`：直接给全量资产的 `browser_download_url`。
* 两个都不给：调用 GitHub Releases API 找最新的「全量」资产（名字含 `all_CVEs_at_midnight`）并下载。
* 走的是与增量管线**同一条入库通道**（`etl.ImportCVEArchive` → `upsertRecord`），**可重入**（重复导入行数不变），可随时 Ctrl-C 中断。
* 本命令**不会**执行数据库迁移，请先运行 `diting migrate`。

### 代价提示

| 阶段 | 量级 |
| --- | --- |
| 下载全量资产 | **约 685 MB**（`YYYY-MM-DD_all_CVEs_at_midnight.zip.zip`） |
| 解压后 | **约 1.4 GB** |
| 记录条数 | **约 35 万条** CVE |
| 增量资产（对照） | `YYYY-MM-DD_delta_CVEs_at_0800Z.zip` 约 0.7 MB |

导入耗时取决于机器与数据库写入速度；M1 验收**不要求**跑完 35 万条全量。

## 相关代码

| 路径 | 作用 |
| --- | --- |
| `internal/etl/adapters/cvelistv5/adapter.go` | 增量适配器：清单获取、条件请求、水位线、失败隔离、并发与重试 |
| `internal/etl/adapters/cvelistv5/parse.go` | 清单（JSON 数组）解析、条目选取、游标 Extra 编解码 |
| `internal/etl/adapters/cvelistv5/cverec/cverec.go` | CVE 记录解析（CVSS、defaultStatus、版本范围、vendor、标题、描述） |
| `internal/etl/importer.go` | `ImportCVEArchive`：双层 zip 展开 + 逐条入库 + sync_runs 记账 |
| `cmd/diting/main.go` | `diting import cvelistv5` 子命令 |
