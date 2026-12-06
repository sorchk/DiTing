# CNNVD 数据源（手工导入通道）

本文说明谛听如何接入 **CNNVD（国家信息安全漏洞共享平台）** 的漏洞数据。

结论先行：**CNNVD 只走手工导入通道，不做自动抓取**。
管理员从官方渠道人工获取年度 XML 包，用 `diting import cnnvd` 导入；
导入走的是与增量管线**同一条入库通道**（`internal/etl/importer.go` → `upsertRecord`），
因此**可重入**（重复导入同一份 XML 包不会产生重复行）。

## 上游实测结论（2026-12-04 控制器实测）

| 项目 | 实测结论 |
| --- | --- |
| 站点形态 | **SPA（单页应用）**，首页 HTML 里没有漏洞数据，数据由前端异步拉取后渲染 |
| 数据接口前缀 | 全部在 `/cnnvdweb/*` 下（如 `/cnnvdweb/tourist/sign`），不是传统服务端渲染接口 |
| 签名接口 | `POST /cnnvdweb/tourist/sign`，请求需带 `X-Appid`、`X-Timestamp` 头，响应体给出后续请求所需的签名字段 |
| 未签名请求 | 返回业务错误码 **`5111 缺少必要的签名校验参数！`** —— 说明服务端强制校验签名参数 |
| XML 包下载入口 | `/homePage/getXmlVulDownloadList`（年度漏洞 XML 包入口），**同属签名 + 权限体系**：未签名/无权限一律被拒 |
| 结论 | **不做逆向抓取**：签名算法与权限校验属站点实现细节，逆向抓取既脆弱又有合规风险 |

**决策（2026-12-04 用户确认）**：M1 的自动同步源为 cvelistV5 + NVD + OSV；
CNNVD 改为「管理员手工导入官方 XML 包」接入，**适配器接口保留但默认关闭**
（`internal/etl/adapters/cnnvd.Adapter.Fetch` 恒返回 `etl.ErrNotSupported`）。

## 获取方式

1. 管理员用**具备 CNNVD 下载权限的账号**登录 <https://www.cnnvd.org.cn/>。
2. 在「数据下载 / 漏洞数据」栏目按年度获取官方 XML 漏洞包（一般按年份发布）。
3. 把 XML 包保存到本地（建议按年份分目录，例如 `./data/cnnvd/2024/`）。
4. 交给运维执行导入命令（见下节）。

> 谛听不代持账号、不自动下载、不缓存官方 XML 包；
> 下载动作与账号权限由管理员在官方站点完成。

## 导入操作手册

```
diting import cnnvd <文件或目录>
```

* `<文件或目录>`：给文件时必须是 `.xml` 文件；给目录时按目录内的 `*.xml` **逐个**导入（按文件名排序）。
* 环境变量 `ETL_IMPORT_ENABLED` 显式关闭（`0` / `false` / `off` / `no`）时命令拒绝执行（与定时抓取开关相互独立）。
* 导入**不会**执行数据库迁移，请先运行 `diting migrate`。
* 输出：每个文件一行统计，最后一行汇总——「导入完成：共 N 条（新增 X / 更新 Y / 失败 Z）」。

示例：

```bash
# 单个 XML 包
diting import cnnvd ./data/cnnvd/2024/cnnvd-2024.xml

# 整个目录（按 *.xml 逐个导入）
diting import cnnvd ./data/cnnvd/2024/
```

### 管理界面导入（运维页「导入」按钮）

管理端「同步运维」页（`/admin/etl`）的数据源表格里，**CNNVD 那一行的操作是「导入」而不是「同步」**——
官方接口需前端签名，没有自动同步通道。点「导入」→ 选 XML 文件（可多选）→ 上传即入库：

* 接口：`POST /api/v1/etl/sources/cnnvd/import`（multipart/form-data，仅 admin）。
* 上传过程显示进度条（官方包常在百 MB 级，没有进度会让人以为页面卡死）。
* 上传与解析是**同步**的：接口返回时数据已经入库，返回体带每个文件的统计（解析 / 新增 / 更新 / 失败 / 失败原因）。
* 单个文件失败不影响其它文件：逐文件给出结果，失败原因原样展示。
* 同样受 `ETL_IMPORT_ENABLED` 开关约束（`0` / `false` / `off` / `no` 关闭时接口返回 403）。
* 审计事件：`etl.import_start` / `etl.import_end` / `etl.import_failed`。

命令行与界面是**同一条导入通道**（同一个解析器、同一套幂等口径、同一把开关），
两条路任选其一即可，重复导入不会产生重复记录。

### 失败与幂等口径

| 情况 | 行为 |
| --- | --- |
| 整包 XML 非法（文件损坏、不是 XML） | **导入中止并返回错误**，不写任何漏洞数据；`sync_runs` 留一条 `status='failed'` 记录并写明原因 |
| 单条记录缺 CNNVD 自身编号 | 该条**跳过**，计入失败数（Total / Failed），其余记录照常导入。只有关联 CVE、没有 CNNVD 编号的条目同样跳过——源内唯一键只能是 CNNVD 编号，用 CVE 顶替会让两条同 CVE 的记录相互覆盖 |
| 单条记录入库失败 | 该条计入失败数，**不中断整批**；失败原因写进 `sync_runs.error` |
| 目录导入时某个文件失败 | 其余文件照常导入，最后汇总失败文件并以非 0 退出码结束 |
| 重复导入同一份 XML | 行数不变，更新计数增加（可重入） |
| 导入被 Ctrl-C 中断 | 已入库的部分保持幂等，重新执行会跳过已入库的记录 |

每次导入都会在 `sync_runs` 留一条记录（`source='cnnvd'`），可观测：
`fetched` = 条目总数，`upserted` = 新增 + 更新，`failed` = 失败数。

## 字段映射

> **免责声明：字段映射基于自造样本推断，真实样本到位后需复核。**
> 当前测试夹具（`internal/etl/adapters/cnnvd/testdata/*.xml`）是自造的 CNNVD 风格最小样本，
> 真实官方 XML 包到位后必须替换夹具并重跑全部用例，必要时调整本表与解析实现。

### 源字段 → 谛听字段

| 谛听字段 | 来源 | 说明 |
| --- | --- | --- |
| `vulnerabilities.source` | 常量 `cnnvd` | 来源标识 |
| `vulnerability_sources.source_id` | 编号类字段：`vulnid` / `vulnerabilityid` / `cnnvdid` / `flawid` / `id` / `number` / `serialnumber` | 元素名先**归一化**（转小写 + 去掉所有非字母数字字符）再匹配，因此 `vuln-id` / `vulnId` / `VULN_ID` 等价；取值形如 `CVE-…` 的**不算**自身编号，只当关联 CVE |
| `vulnerabilities.primary_id` | 关联 CVE（`cveid` / `cve-id` / `CVE_ID` / `cveids` / `cveref` 等）优先，其次自身 CNNVD 编号 | 有关联 CVE 时主键取 CVE（便于与 cvelistV5 等来源合并）；无关联时取 `CNNVD-…`。**只认显式 CVE 字段**：编号字段里的 CVE 形态取值与参考链接里的 CVE 都**不**算关联 |
| `vulnerabilities.title` | `title` / `vulnname` / `vulnerabilityname` / `vulntitle` / `name` | 多候选取第一个非空 |
| `vulnerabilities.description` | `description` / `vulndescription` / `desc` / `detail` / `summary` / `content` | 同上 |
| `vulnerabilities.severity` | `haseval` / `hasevel` / `harmlevel` / `level` / `severity` / `cvsslevel` / `risklevel` / `grade` | 中文（严重 / 高危 / 中危 / 低危）与英文（CRITICAL / HIGH / MEDIUM / LOW）都能映射到 `critical` / `high` / `medium` / `low`；无等级但有 CVSS 分时按分数区间推导 |
| `vulnerabilities.cvss_v3_score` | `cvssscore` / `cvss3score` / `cvssbasescore` / `basescore` / `score` / `cvss` | 字段里放的是向量串时按向量解析 |
| `vulnerabilities.cvss_v3_vector` | `cvssvector` / `cvss3vector` / `vector` / `vectorstring` | 向量串 |
| `vulnerabilities.cwe_ids` | `cweid` / `cweids` / `cwe` / `weaknessid` | 多值按逗号/分号/空白拆分 |
| `vulnerabilities.published_at` / `modified_at` | `publishdate` / `pubdate` / `releasedate` / `reportdate` / `date`；`updatedate` / `modifydate` / `lastmodified` | 多种时间格式均可解析，解析不了就留空 |
| `vulnerabilities.ref_urls` | `url` / `referenceurl` / `refurl` / `detailurl` / `link` / `reference` | 参考链接 |
| `affected_products.vendor` | 常量空串 | CNNVD XML 不带厂商；**不能写 NULL**（Postgres 里 NULL 互异，会让唯一键失效） |
| `affected_products.product` | `productname` / `name` / `product` / `software` / `softwarename` | 归一化为小写 |
| `affected_products.product_display` | 同上（原文） | 保留原始写法用于展示 |
| `affected_products.range_kind` | 常量 `unknown` | CNNVD 的版本串粒度不足以判定区间类型 |
| `affected_products.version_range_raw` | `version` / `versions` / `versionrange` / `affectedversion` / `versionstring` | 存**原文版本串**；缺失时由 `domain.EnsureVersionRangeRaw` 兜底（`unspecified`） |
| `vulnerability_sources.raw` | 记录整棵 XML 子树 | 以 JSON（`{"source":"cnnvd","xml":"…"}`）留原文，便于回溯。流式解析下每条的原文只包含该条子树，内存不随包体积增长 |

### 解析规则

* **键名归一化**：元素名与属性名统一转小写并去掉所有非字母数字字符后比较，
  因此 `cve-id` / `cveId` / `CVE_ID` / `cveid` 视为同一个键。
* **多候选取第一个非空**：每个字段都有候选名集合，按集合顺序取第一个非空值。
* **未知元素与未知属性一律忽略**，不报错（官方 XML 会随版本增字段）。
* **解析是流式的**：识别到记录元素时只解码这一棵子树，解完立刻转成记录并释放；
  整包 XML 的元素树不会同时驻留内存（元素名不认识时才会走"按编号键兜底"的树遍历路径）。
* **缺编号的条目跳过**并计入失败数，绝不写入空 `primary_id` 的记录。
* **无 CVE 关联时不生成 CVE 别名**：主键保持 `CNNVD-…`，标记为国内源专属漏洞。

## CNVD 备选评估（暂不采用）

| 项目 | 结论 |
| --- | --- |
| 候选来源 | [CNVD 中国国家漏洞信息共享平台](https://www.cnvd.org.cn/flaw/list.htm) |
| 实测结果 | **HTTP 521**（Web 服务器拒绝连接），列表页同样有反爬措施 |
| 结论 | **暂不采用**：与 CNNVD 同属需要人工介入的国内源，且可达性与反爬强度都不比 CNNVD 更好；待人工导入通道稳定后再评估 |

## 相关代码

| 路径 | 作用 |
| --- | --- |
| `internal/etl/adapters/cnnvd/cnnvdrec/cnnvdrec.go` | XML 解析实现（键名归一化、字段候选集、中英文等级映射、受影响产品提取） |
| `internal/etl/adapters/cnnvd/parse.go` | 对外 API：`ParseXML` / `ParseXMLWithStats` |
| `internal/etl/adapters/cnnvd/adapter.go` | 适配器桩：`Fetch` 恒返回 `etl.ErrNotSupported`（默认关闭自动同步） |
| `internal/etl/importer.go` | `ImportXML`：整包解析 → 逐条 upsertRecord → `sync_runs` 记账 |
| `cmd/diting/main.go` | `diting import cnnvd <文件或目录>` 子命令 |
| `internal/etl/adapters/cnnvd/testdata/` | 测试夹具（**自造样本**，真实样本到位后替换） |
