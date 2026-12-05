# OSV 数据源说明

OSV（开源漏洞数据库）以生态包为单位批量发布 advisory，覆盖 npm、PyPI、Go、Maven、Debian、Alpine 等生态。谛听用它补齐"包名 → 漏洞"的映射，这是 NVD 覆盖最弱的部分。

## 生态包

```
GET https://storage.googleapis.com/osv-vulnerabilities/<生态>/all.zip
```

实测体积（2026-12-04，GCS `x-goog-stored-content-length`）：npm =223354081（223MB）、PyPI =38469227（38MB）、Go =13154387（13MB）、Maven =10586446（10MB）、Debian =90468054（90MB）、Alpine =10215417（10MB），合计约 386MB。npm 包内 233656 个 entry，ETag `"19d08fd61e2d010cd2875f0919dcc6cf"`。

- zip 内是每个 advisory 一个 JSON 文件。
- **没有增量接口**，所以每次靠 `ETag` / `If-None-Match` 判断是否变化；命中 304 就跳过该生态（返回空批次并保留 ETag）。
- 单个生态下载或解析失败只跳过该生态，不影响其它生态；失败计入 `failed_ids`。

### 桶目录名首字母大写（必须注意）

配置侧（`ETL_OSV_ECOSYSTEMS`）统一写小写名，但桶里的真实目录名**首字母大写**：`npm` → `npm`、`pypi` → `PyPI`、`go` → `Go`、`maven` → `Maven`、`debian` → `Debian`、`alpine` → `Alpine`。只有 `npm`、`crates.io`、`opam`、`openEuler`、`openSUSE` 是全小写。

直接把配置里的小写名拼进 URL 会 404 —— 六个生态里只有 npm 命中得了，而这种失败会被"单生态失败就跳过"的容错逻辑吞掉，看起来同步成功了。映射表在 `internal/etl/adapters/osv/ecosystems.go` 的 `bucketDirs`（约 50 项），`resolveEcosystem` 按大小写不敏感查表，查不到就原样发出请求，好让 404 报出"生态包不存在"而不是拿猜出来的目录名去试。

### 关于"增量包"

PRD 写的是"OSV GCS 增量包"，但 2026-12-05 实测**并不存在**：

| 尝试 | 结果 |
| --- | --- |
| `GET /<生态>/modified.zip` | 404（npm / PyPI / Go / Maven / Debian / Alpine / crates.io / nuget / rubygems 全部） |
| `GET /<生态>/modified.json`、`all.json` | 404 |
| `POST https://api.osv.dev/v1/vulns/modified` | 405（路由只匹配 `/v1/vulns/{id}`） |
| `GET https://api.osv.dev/v1/vulns/modified` | `{"code":5,"message":"Vulnerability not found"}` |

结论：**OSV 只有全量快照包，`ETag` / 304 短路是当前唯一可行的增量机制** —— 包没变就整个生态跳过；包变了只能重下全量（npm 223MB）。

桶里另外还有逐条 JSON（`https://storage.googleapis.com/osv-vulnerabilities/npm/GHSA-2234-fmw7-43wr.json`）和 GCS 列表 API（`https://storage.googleapis.com/storage/v1/b/osv-vulnerabilities/o?prefix=npm/&fields=items(name,updated,md5Hash,size)`，单页约 0.8s），可以按 `updated` / `md5Hash` 做真增量。**当前实现未走这条路**，属后续可选项。

## 生态列表

由 `ETL_OSV_ECOSYSTEMS` 配置，默认 `npm,pypi,go,maven,debian,alpine`。

## 字段映射

| OSV 字段 | 谛听字段 |
| --- | --- |
| `id` | `source_id` |
| `aliases` 里的首个 CVE 别名 | `primary_id`（经 `NormalizePrimaryID` 归一） |
| `aliases` 里的其它别名 | 转成 `https://nvd.nist.gov/vuln/detail/<别名>` 进 `ref_urls` |
| `upstream` 里的 CVE | 规范 ID 的第二顺位来源（见"身份口径"） |
| `summary` | `title` |
| `details` | `description` |
| `published` / `modified` | `published_at` / `modified_at` |
| `withdrawn` 非空 | `status = withdrawn` |
| `database_specific.severity`（大写） | `severity`（优先） |
| `severity[]` 的 CVSS 向量串 | 用 `internal/cvss` 补出 `cvss_v3_score` / `cvss_v3_vector` |
| `database_specific.cwe_ids[]` | `cwe_ids` |
| `affected[].package.name` | `affected_products.product`（归一后） |
| `affected[].package.ecosystem` | `affected_products.ecosystem`（归一成基础生态名） |
| `affected[].ranges[]` | 版本区间（优先） |
| `affected[].versions[]` | 精确版本（ranges 缺失时） |

### ecosystem 归一

`affected[].package.ecosystem` 实测有三种形态，统一归一成**基础生态名**（小写）：

| 原始值 | 归一后 |
| --- | --- |
| `npm` / `PyPI` / `Go` / `Maven` / `NuGet` / `Hex` / `crates.io` / `Pub` | 同名小写（`PyPI`→`pypi`、`Go`→`go`、`crates.io`→`crates.io`） |
| `Alpine:v3.14` / `Debian:13` / `Ubuntu:22.04` | 去掉 `:版本` 后缀 → `alpine` / `debian` / `ubuntu` |
| `Linux` / `Red Hat` / `SUSE` | 同名小写 |

一条 advisory 可以跨生态（`affected[]` 里每条的 `package.ecosystem` 各不相同），因此**每条 `affected` 各取自己的生态**，不是整条 advisory 共用一个。

归一是必须的：`affected_products` 的唯一键含 `ecosystem`，不归一会让 `PyPI` 和 `pypi` 变成两行，也会让 `Alpine:v3.14` 和 `Alpine:v3.15` 各占一行。

## 身份口径

规范 ID（`primary_id`）的选取顺序：

1. `aliases` 里的首个 CVE 别名；
2. **`upstream` 里的 CVE**；
3. 自身 id。

`upstream` 是发行版 advisory 指向上游漏洞的通道。举例：Alpine 的 `ALPINE-CVE-2006-20001` 自身 id 不是 CVE，`aliases` 里通常也没有 CVE，但 `upstream` 里有 `CVE-2006-20001`。**没有这条通道时，这条 Alpine advisory 和 cvelistV5 里的同一条漏洞对不上**，会落成两条互不相干的漏洞记录。

以上都取不到时回落用自身 id —— GHSA-、OSV- 以及生态自身的编号（GO-、PYSEC-、RUSTSEC-、DSA-、ALSA-、USN-、RHSA- 等）本身就是**全局唯一公开编号**，可直接作为漏洞身份。

## 版本区间

- `ranges[].type` 实测取值是 `ECOSYSTEM`（另有 `SEMVER`、`GIT`）。
- `ECOSYSTEM` / `SEMVER` → `range_kind=semver`，`events` 里的 `introduced` / `fixed` / `last_affected` 映射到 `version_start` / `version_end` / `last_affected`。
- `GIT` → `range_kind=unknown`（提交区间无法用版本号比较，因此**不做版本过滤**，宁可多列也不误杀）。
- **ranges 优先**：只有当 advisory 没有 `ranges` 时，才用 `versions[]` 逐条生成 `version_exact` 记录。

## 严重等级

- `database_specific.severity` 是大写字符串（`CRITICAL` / `HIGH` / …），经 `domain.NormalizeSeverity` 归一。
- `severity[]` 里只有 CVSS **向量串**、没有分数，需要自己算：v3.x 按规范公式算 base score，v4 没有闭式公式（分数由模型给出）→ **v4 只保留向量串，分数留空**。
- 两者都没有时严重等级为 `unknown`（**0 分映射为 `unknown` 而不是 `low`**）。

## 厂商字段

OSV 不提供厂商，`vendor` 写**空字符串**（不能写 NULL —— `affected_products` 的唯一键含 vendor，写 NULL 会让唯一约束失效、进而丢行）。

## 窗口模型与游标

生态包是全量快照且很大（npm 22 万条 / 223MB），一次性抓完会让单次内存占用失控。所以适配器把一次同步拆成**两层**：

- **轮次（cycle）**：一轮走完全部生态。
- **窗口（window）**：每轮内，一个生态的包按 entry 序号切窗，每轮 `Fetch` 只交出一段（默认 5000 条）。窗口大小 `windowEntries`；六个生态合计约 80 轮，远低于管线默认的 1000 轮上限。

游标（`sync_state.cursor` 的 `extra`）里存着进度：

| 游标键 | 含义 |
| --- | --- |
| `osv_eco` | 当前处理的生态（基础生态名，小写） |
| `osv_entry` | 当前生态内下一条待处理 entry 的序号 |
| `osv_etag:<eco>` | **当前正在处理的这个包**的 ETag。只用于续传时判断包体是不是变了（包变了 → entry 序号失效 → 从头开始） |
| `osv_done:<eco>` | **该生态已完整入库的那份快照**的 ETag。只有它允许拿去做 `If-None-Match` 条件请求 |
| `osv_cycle` | 上一轮已跑完全部生态，下一轮据此重置轮次状态 |
| `failed_ecos` / `failed_ids` / `skipped_count` | 抓取失败的生态 / 解析失败的 entry / 跳过数 |

### 为什么 ETag 要分两个键

如果"正在处理的包"和"已完整入库的快照"共用一个 ETag 键，会出现这个坑：某生态在一轮里没跑完就被中断（进程被杀，或某窗口解析失败后跳到下一个生态），游标里只写下了半截进度对应的 ETag。下一轮该生态从头开始时拿这个 ETag 发 `If-None-Match`，包没变 → 服务端回 304 → **该生态被永久跳过**，剩下的数据再也补不齐，而且**没有任何报错**。实测表现为"npm 只有前 11 万条，后 12 万条永远不来"。

所以拆成两个键：只有生态**完整跑完**（`consumed >= 包内条目数`）才写 `osv_done:<eco>`，条件请求也只用它。半途而废的生态不写，下次仍会被完整重抓。

### 容错

- 单个生态抓取失败 → 写进 `failed_ecos` 和游标的 `etl.ExtraKeyErrors`，**继续处理后面的生态**，不中断整批。
- 单条 advisory 解析失败 → 写进 `failed_ids`，跳过该条继续。
- 只要 `etl.ExtraKeyErrors` 非空，本次同步在 `sync_state.last_status` 记为 `failed` —— 数据不完整不能记成功，否则调度器会以为这轮已经拉全了。

## 全量实测（2026-12-05）

在 127.0.0.1:5436/diting（PostgreSQL 18.3）上跑完六生态全量：

| 指标 | 实测值 |
| --- | --- |
| 抓取 / 入库 / 失败 | **369626 / 369626 / 0**（`sync_runs.status='ok'`） |
| 耗时 | **94 分 27 秒**（15:50:50 → 17:25:17） |
| 吞吐 | **约 65 条/秒**（R14 的目标线是 ≥20 条/秒） |
| `vulnerability_sources`（source='osv'） | 369422 行（比抓取数少 204 —— 同一条 advisory 同时出现在多个生态包里，`(source, source_id)` 唯一键下后写的覆盖先写的） |
| 关联漏洞（`vulnerabilities`） | 331567 行 |
| `affected_products`（source='osv'） | 595578 行 |
| 磁盘占用 | 三表合计 **2103 MB**（`vulnerability_sources` 1243MB / `vulnerabilities` 652MB / `affected_products` 207MB），整库 2301 MB |

**磁盘占用对照 D12 的 5–15 GB 预算**：OSV 六生态全量只占 2.3 GB，在预算内（`vulnerability_sources` 占大头是因为按 D3 要求保留了全部 raw JSON）。加上 cvelistV5 全量与 NVD 后仍在同一量级，无需缩减生态或历史范围。

受影响产品按生态分布（一个生态可能一行 advisory 展开成多条产品行）：

| 生态 | `affected_products` 行数 |
| --- | --- |
| npm | 261942 |
| debian | 199165 |
| pypi | 47263 |
| alpine | 38182 |
| maven | 26635 |
| go | 21131 |
| 其余 8 个生态（nuget / rubygems / packagist / crates.io / swifturl / github actions / hex / pub） | 合计 1260 |

### 第二轮：增量短路

全量跑完后再执行一次同样的命令：

```
diting sync --source osv --allow-remote
```

**2.26 秒结束，抓取 0 条、入库 0 条** —— 六个生态的包都没变，全部命中 304 被跳过。这验证了两件事：条件请求用的是 `osv_done:<生态>`（完整入库的那份快照），以及包体没变时确实不会重复抓取 386 MB。

## 手动触发

```
diting sync --source osv [--ecosystems npm,pypi] [--allow-remote]
```

手动触发与每日定时调度**共用同一个适配器工厂**（`cmd/diting/serve.go` 的 `newAdapterFactory`）、同一份游标、同一把会话级 advisory lock —— 所以手动跑一次不会和定时任务互相踩，也不会重复计数。`--ecosystems` 可以只跑单个生态做验证。

远程数据库必须显式加 `--allow-remote`（和 `diting migrate` 一致）。

