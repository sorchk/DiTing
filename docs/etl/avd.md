# AVD（阿里云漏洞库）数据源

AVD 是**可选补充源**，默认关闭。它抓的是 [阿里云漏洞库](https://avd.aliyun.com/) 首页的公开列表，只取列表页核心字段，不抓详情页。

## 为什么默认关闭

- 站点结构不稳定：首页是服务端渲染的表格，但 `/nvd/list`、`/high-risk/list`、`/nonvd/list` 这些分页列表有反爬保护（返回 JS 挑战页），能稳定取到的只有首页。
- 它是补充源：AVD 的编号体系与 CVE 有重叠，绝大多数条目都能从 cvelistV5 / NVD 侧拿到更权威的字段（来源优先级 cvelistV5 > NVD > CNNVD > OSV > AVD）。
- 设计文档 §10 对它的要求是「默认关闭；失败静默跳过；仅列表页核心字段」。

## 怎么用

1. 在**管理端 → 系统设置 → ETL** 里打开「启用 AVD 来源」（对应设置键 `etl.avd_enabled`，环境变量 `ETL_AVD_ENABLED`）。
2. 「AVD 抓取周期」（`etl.avd_crawl_interval` / `ETL_AVD_CRAWL_INTERVAL`，默认 `24h`）决定定时调度多久抓一次。
3. 需要立刻抓一次时：
   - 管理端 → **同步运维** → AVD 行 → 「同步」（手动触发不受抓取周期限制）；
   - 或命令行：`./bin/diting sync --source avd --allow-remote`。

## 抓到的字段

| 字段 | 来源列 | 说明 |
| --- | --- | --- |
| 编号 | 详情页链接 `/detail?id=AVD-YYYY-NNNNN` | 源内唯一编号 |
| 标题 | 第 2 列 | 例：`Ivanti Connect Secure 请求头权限绕过漏洞（CVE-2026-104935）` |
| CWE | 第 3 列按钮 | 例：`CWE-290` |
| 发布日期 | 第 4 列 | `YYYY-MM-DD` |
| 关联 CVE | 第 5 列按钮的 title | 有则作为规范 ID，没有则用 AVD 编号（C1 回退链） |

详情页正文、CVSS、受影响产品**不在抓取范围**（设计定位为列表页核心字段）。

## 失败会怎样

按设计要求「失败静默跳过」：

- 网络错误、站点返回非 200、页面结构变化导致一条都解析不出来 —— **不报错、不影响其它来源**，本轮该源贡献 0 条。
- 但「静默」不等于「不可见」：原因会写进 `sync_state.cursor` 的 `avd_note` 字段（运维界面的来源状态里能看到）。

## 实现要点

- 适配器：`internal/etl/adapters/avd/adapter.go`（不引入 HTML DOM 解析依赖，按「行 → 单元格」正则取字段）。
- 抓取周期判定在适配器工厂（`cmd/diting/serve.go` 的 `avdDue`）：手动触发用上下文标记 `etl.WithManualTrigger` 跳过周期检查。
- 真实冒烟测试：`go test -tags live ./internal/etl/adapters/avd/ -run Live -v`。
