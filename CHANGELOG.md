# 变更日志

### v0.10.0  2026-12-06

MCP 检索工具收敛与检索规则升级：只保留 `search_vulnerabilities`，参数只剩软件名、版本号与其他文字三个，检索结果最多 20 条并带上 PoC 线索。

1. 添加了什么功能
   - **新的高精度检索管线**（`internal/search/precision.go`）：先按软件名圈定受影响范围（别名 → 产品名 → 库内模糊名），再按版本判定，然后多路召回（产品 / 关键词 / 向量语义）并用 RRF 融合，最后用重排模型精排。排序键依次为：重排分 → 融合分 → 关键词覆盖率 → 版本命中档位（`exact` > `range` > `unknown`）→ CVSS → 发布时间 → 主键。
   - **检索结论分类**（`reason`）：`ok` / `no_match_for_product` / `version_not_affected` / `product_unresolved` / `ambiguous_product`。软件未收录时严格返回空结果并说明原因，不做全库近似兜底。
   - **PoC 线索派生**（`internal/search/poc.go`）：每条结果都带 `poc` 对象（`available` / `confidence` / `evidence` / `urls` / `summary`），在检索层从各来源原始记录派生——源官方标记（置信度 `source`）优先，其次引用链接特征（置信度 `heuristic`）。库内基本没有 PoC 正文，`summary` 多数为空，宁可空着也不编。PoC 默认不参与排序，只有当关键词表达可利用意图时才作提升信号。
   - **`_meta` 新增** `com.diting/reason`、`com.diting/pool-truncated`、`com.diting/product-match` 三个键。

2. 修复了什么问题
   - **MCP 工具面过宽**：此前对外暴露 `search_vulnerabilities` 与 `get_vulnerability` 两个工具、检索工具带 12 个参数，Agent 难以正确调用。现在只保留一个工具、三个参数（`software_name` / `version` / `keyword`），参数类型非法或出现表外参数一律报错而不是被忽略。
   - **无匹配时语义不清**：以前查不到结果只能返回空数组，无法区分「软件没收录」「版本不受影响」「确实没有漏洞」。现在有 `reason` 与 `message` 说明。
   - **关键词只当硬门槛**：旧口径下关键词不命中就是零结果。现在关键词既参与召回也参与排序（覆盖率信号），不命中不再一刀切掉全部结果。

3. 修改或优化了那些东西
   - **MCP 下线 `get_vulnerability` 工具**：漏洞详情随检索结果一并返回，需要按编号精确查询时走 REST 检索接口的 `id` 参数。HTTP 检索接口、前端检索页、ETL 同步、版本判定与重排客户端均不受影响。
   - **检索结果上限 20 条**（原分页接口每页最多 100 条）：MCP 侧返回精简结果，避免 Agent 上下文被长列表淹没。
   - **产品解析补上模糊兜底**：库内确有三个层级（精确别名 → 归一产品名 → trigram 模糊名，阈值 0.60，最高分与次高分差不足 0.10 视为歧义不采纳），仍以用户明确给出的软件名为准。
   - **版本判定逻辑复用**：`resolveProductScope` 拆出 `scopeFromCandidates`，新旧两条检索路径共用同一套版本区间判定，REST 行为不变。
   - **新增池内语义检索**（`semanticSearchInPool`）：语义召回限定在候选池内计算，避免全库向量扫描。
   - **文档同步**：README 的「漏洞检索」章节拆分为「MCP 工具」与「REST 检索接口」两节；`docs/README-dev.md` 的 MCP 验收步骤同步。

### v0.9.2  2026-12-06

修复 NVD 同步的抓取超时：慢速下载不再被误杀，读体失败会自动重试，响应体超限会自动调小分页。

1. 添加了什么功能
   - 无新增功能。

2. 修复了什么问题
   - **NVD 抓取被整体超时误杀**（`来源 nvd 抓取失败：读取 NVD 响应失败：context deadline exceeded (Client.Timeout or context cancellation while reading body)`）：ETL 抓取用的是 `http.Client.Timeout`，它覆盖的是"发出请求到读完响应体"的整个过程。NVD 单页 JSON 数十 MB（2000 条/页），慢速但稳定的下载会在读体阶段被判死，报错发生在**上游已经开始回数据、只是回得慢**的时候。同一问题在 OSV（生态包最大约 214MB）与 cvelistv5 上同样存在。
   - **读体失败直接判死、整轮同步白跑**：NVD 适配器在读响应体失败时立即返回错误，不重试。连接被重置或网络抖动能废掉一整轮同步（前面已抓完的窗口一起作废）。现在读体失败会退避后重发同一个请求，重试耗尽才报错。
   - **响应体超限被静默截断**：读取上限原先用 `io.LimitReader` 截断，超限时拿到的 JSON 是不完整的，解析报的是"意外的结尾"，看不出真正原因是响应体太大。现在超限会显式报错，并自动把分页减半（下限 200）后重试同一页——这一页记录太密时只有分页调小才抓得完，不会让这个窗口永远抓不完。

3. 修改或优化了那些东西
   - **新增大体积下载客户端** `settings.NewBulkHTTPClient`（`internal/settings/proxy.go`）：把抓取的超时语义从"整体超时"换成三段式——响应头超时 5 分钟（上游要先算完整页才吐响应头）、**空闲读超时**（连续 `ETL_HTTP_TIMEOUT` 没收到任何数据才算卡死）、整体上限 60 分钟兜底。慢速但持续有数据的下载能通过，卡死的连接会被掐断。`settings.NewHTTPClient` 语义不变，模型 API 调用仍用它。
   - **ETL 抓取改用大体积客户端**（`cmd/diting/serve.go`）：cvelistv5 / nvd / osv / avd 统一使用。
   - **各适配器缺省超时放宽到 10 分钟**：NVD（60s → 10m）、OSV（`DefaultTimeout`）、cvelistv5（`defaultTimeout`）。
   - **`ETL_HTTP_TIMEOUT` 语义变为空闲读超时**（默认仍是 `60s`）：`internal/config/config.go` 字段注释、`cmd/diting/main.go` 的启动输出、`.env.example`、`docs/deployment.md`、README 同步说明。
   - **版本号**：服务对外版本号由 `0.9.1` 升级到 `0.9.2`（`cmd/diting/serve.go` 的 `appVersion`）。

### v0.9.1  2026-12-06

管理端弹窗宽度修复：下钻明细列表与漏洞详情两个窗口此前被基础组件的窄宽度上限卡死，内容显示不全。

1. 添加了什么功能
   - 无新增功能。

2. 修复了什么问题
   - **弹窗宽度被基础样式压成 384px**：弹窗基础组件（`web/components/ui/dialog.tsx`）自带 `sm:max-w-sm`，而调用方传入的 `max-w-5xl` / `max-w-2xl` 属于不带断点前缀的类，tailwind-merge 视为两个不同的变体而同时保留，`sm:max-w-sm` 在桌面端始终胜出——于是「已入库明细」窗口（声明 `max-w-5xl`）和检索页漏洞详情窗口（声明 `max-w-2xl`）实际都只有 384px 宽，表格右侧的等级、状态、发布时间等列直接被裁掉，详情窗口的长标题、描述和参考链接也溢出到弹窗边框之外。
   - **弹窗内长内容撑破容器**：`DialogContent` 是单列 grid，grid 子项默认 `min-width: auto`，长文本不会收缩换行而是溢出到弹窗外。现在给直接子项加 `min-w-0`，长标题与描述按弹窗宽度正常换行。

3. 修改或优化了那些东西
   - **弹窗宽度策略改为「调用方说了算」**：基础组件去掉 `sm:max-w-sm`，默认改为 `sm:max-w-lg`；各调用方统一改用带断点前缀的 `sm:max-w-*`（同变体由 tailwind-merge 正常覆盖，不再互相打架）。已入库明细窗口 `sm:max-w-6xl`（1152px）、检索页漏洞详情窗口 `sm:max-w-3xl`（768px）、导入结果窗口 `sm:max-w-3xl`、MCP 令牌弹窗 `sm:max-w-lg`。
   - **明细表格列宽明确化**：编号、源内编号两列固定 176px，名称列给 224px 下限并保留截断加悬浮提示，表格整体 `min-w-[960px]`，窗口更窄时横向滚动而不挤压列。
   - **详情窗口文本不再被截断**：漏洞标题、描述加 `break-words`，参考链接由单行截断改为 `break-all` 完整换行显示。
   - **版本号**：服务对外版本号由 `0.9.0` 升级到 `0.9.1`（`cmd/diting/serve.go` 的 `appVersion`）。

### v0.9.0  2026-12-06

管理端「MCP 令牌」升级为「MCP 服务」页：上半部分列出本服务对外提供的 MCP 工具，可直接填参数试调；下半部分保留原有的 MCP 令牌管理。

1. 添加了什么功能
   - **MCP 工具清单接口**：`GET /api/v1/mcp/tools` 返回本服务对外提供的全部 MCP 工具（名称、标题、说明、输入/输出 JSON Schema、是否只读）。工具定义以 `internal/mcp.ToolDefinitions()` 为唯一来源，与 MCP 协议 `tools/list` 完全同源，不会出现两处维护漂移。
   - **MCP 工具试调接口**：`POST /api/v1/mcp/tools/test`（请求体 `{name, arguments}`）直接在服务端调用指定工具，返回 `{ok, is_error, text, structured, duration_ms}`；未知工具、参数不合法返回 400，工具自身报错则以 200 + `is_error=true` 返回，便于界面区分「调用没发出去」与「调用了但结果失败」。
   - **MCP 服务页**：前端新增 `/admin/mcp`，上方是工具列表与试调表单（按工具 JSON Schema 动态生成字段：布尔 → 开关、枚举 → 下拉、整数 → 数字输入、字符串 → 文本输入；实时预览请求参数；结果区展示成功/失败、耗时、返回文本与结构化 JSON），下方是原有的 MCP 令牌列表（创建/吊销、明文只显示一次、客户端配置 JSON）。
   - **试调审计**：每次试调写入审计日志，动作 `mcp.tool_call`，详情记录工具名与来源 `admin_console`。

2. 修复了什么问题
   - **接入前无法验证行为**：此前只能靠手工拼 JSON-RPC 请求或直接查库来判断工具行为，管理员在把 MCP 客户端接进来之前没有可用的验证入口；现在可在界面上直接试调并看到结构化结果。
   - **工具清单与协议脱节的风险**：工具清单若单独维护，与 `tools/list` 很容易出现偏差；现在两者同源生成。

3. 修改或优化了那些东西
   - **导航改名**：顶部导航「MCP 令牌」→「MCP 服务」，入口由 `/admin/tokens` 迁到 `/admin/mcp`；旧路径 `/admin/tokens` 保留为兼容页，访问后自动跳转到 `/admin/mcp`（静态导出不支持服务端重定向，故用前端跳转）。
   - **页面拆分**：令牌逻辑抽到 `web/app/(app)/admin/mcp/token-panel.tsx`，工具试调抽到 `tool-panel.tsx`，页面本身只做组合。
   - **接口口径**：管理端 REST 字段用下划线（`input_schema` / `output_schema` / `read_only`），与项目其它接口一致；工具入参名保持工具自身语义（`software_name` 等）。
   - **权限**：工具清单与试调接口与令牌接口一致，均要求登录 + 管理员权限 + 未处于强制改密状态。
   - **版本号**：服务对外版本号由 `0.8.3` 升级到 `0.9.0`（`cmd/diting/serve.go` 的 `appVersion`）。
   - **测试**：新增 `internal/api/handlers_mcp_test.go`（工具清单、需登录、检索试调、查无此漏洞、未知工具、缺工具名、参数类型非法）。
   - **文档**：`README.md` 管理端页面表与初始化步骤、`docs/web-frontend.md` 目录结构与页面接口对应表同步更新。

### v0.8.3  2026-12-06

服务启动后自动处理待处理的向量化回填：ETL 同步入库的新漏洞不再需要管理员手工跑回填命令，向量队列会由服务内的常驻消费者自动消化。

1. 添加了什么功能
   - **服务内常驻回填消费者**：新增 `internal/vector/consumer.go`（`Consumer` / `NewConsumer` / `ConsumerOptions`），复用既有 `Worker` 的取任务、退避与重试口径；`serve` 启动后拉起消费者，把 `embedding_jobs` 里已有的待办消费掉（并发 4、每批 32 条、失败重试 3 次、失败退避 10 秒、队列空时 5 秒轮询一次）。
   - **启动时重排僵尸任务**：新增 `vector.RequeueStale`，服务启动时把卡在 `processing` 超过 10 分钟的行重排回 `pending`（`attempts` 清零）——进程被强杀留下的僵尸行原本永远不会被消费，还会让「回填是否完成」的判据（待办+处理中=0）永远不成立。
   - **开关与调参环境变量**：`EMBEDDING_AUTO_BACKFILL`（默认开启）、`EMBEDDING_BACKFILL_WORKERS`、`EMBEDDING_BACKFILL_BATCH`、`EMBEDDING_BACKFILL_MAX_ATTEMPTS`、`EMBEDDING_BACKFILL_BACKOFF`、`EMBEDDING_BACKFILL_IDLE_INTERVAL`；启动摘要与 `.env.example` 同步列出。

2. 修复了什么问题
   - **新入库漏洞的向量长期缺失**：此前回填只有 `diting embedding backfill` 一条手工命令，ETL 同步把新漏洞排进队列后没人消费，语义检索长期处于 `degraded=true`（`embedding_rebuilding`）的降级态，管理员不记得跑命令就一直缺向量。现在队列由服务自动消化。

3. 修改或优化了那些东西
   - **消费范围有意收窄**：服务启动只消费队列里**已有**的待办，**不做**全量入队（`EnqueueAllMissing` 仍是 `embedding backfill` 命令的职责），避免一次性把向量服务打爆；已判 `failed` 的记录**不自动重排**，仍需 `diting embedding backfill --retry-failed` 手工捞回。
   - **降级不拦启动**：没配置向量服务时自动消费不启动，只在启动日志打印提示，检索仍按纯工程模式降级运行。
   - **参数容错**：`internal/config` 解析回填参数时，非法整数/布尔/时长仍报错；非正数（0 或负）按「未设置」回落到默认值，而不是让服务起不来。
   - **版本号**：服务对外版本号由 `0.8.2` 升级到 `0.8.3`（`cmd/diting/serve.go` 的 `appVersion`）。
   - **测试**：新增 `internal/vector/consumer_test.go`（消费者消费待办、已判失败的任务不被自动重排、重排只动僵尸 `processing` 行）；`internal/config/config_test.go` 新增回填参数的默认值、覆盖、非法值与非正数回落用例。
   - **文档**：`docs/deployment.md` §1.1 与 §11.2 改写（原写「`serve` 不自动回填」）并补环境变量表；README「命令一览」与「运维与审计」补充自动回填说明与环境变量表。

### v0.8.2  2026-12-06

顶部导航去掉「个人中心」入口，只保留在右上角用户菜单里。

1. 添加了什么功能
   - 无（本次为界面入口调整，不新增功能）。

2. 修复了什么问题
   - **顶部导航与用户菜单重复**：同一个「个人中心」既在顶部导航里出现一次，又在右上角用户菜单里出现一次。现在顶部导航不再显示「个人中心」，用户菜单中的入口原样保留。

3. 修改或优化了那些东西
   - **前端**：`web/components/app-shell.tsx` 的 `NAV_ITEMS` 删除 `{ href: "/profile", label: "个人中心" }`（桌面端导航与移动端横向滚动导航共用同一份配置，两处同时生效）；用户下拉菜单中的「个人中心」项保持不变。
   - **版本号**：服务对外版本号由 `0.8.1` 升级到 `0.8.2`（`cmd/diting/serve.go` 的 `appVersion`）。

### v0.8.1  2026-12-06

同步状态自愈：进程被重启/杀掉后遗留的「运行中」不再一直卡在界面上，多实例部署时同一来源也只会有一个实例在同步。

1. 添加了什么功能
   - **启动自愈**：`internal/etl` 新增 `ReapInterruptedRuns`，`serve` 启动时把「started_at 早于本次启动、且没有任何实例持有同步锁」的残留 `running` 记录收尾为 `failed`（补 `finished_at` 与原因），`sync_state.last_status` 一并改为 `failed`；`sync_state.last_error` 保留原有的失败原因（例如 NVD 的超时），不会被覆盖。
   - **同步中判定改为锁感知**：`internal/etl` 新增 `SourceLockHeld`，用 advisory lock（键 `diting:etl:<来源>`）判断「是否真的有实例在跑」。运维界面只在真有实例持锁时显示「同步中」；只剩残留行时显示「失败」并注明「同步被中断（进程退出），未正常收尾」，手动触发也不再被 409 挡住。

2. 修复了什么问题
   - **服务重启后界面永远显示「同步中」**：进程被杀时那一轮同步来不及收尾，`sync_runs` 里那行永远停在 `running`、`sync_state.last_status` 也停在 `running`，界面按钮一直禁用、手动触发一直返回 409，看起来像同步卡住。现在这类残留会被识别为「已中断」，并在服务启动时被收尾。
   - **多实例部署时可能重复同步同一来源**：同步互斥此前只有 advisory lock 一道防线，残留状态会让别的实例误判「正在跑」而长期跳过该源。现在「是否在跑」以锁为准（跨实例准确），残留状态不再挡路，也不会误伤别的实例正在跑的同步。

3. 修改或优化了那些东西
   - **后端**：新增 `internal/etl/lock.go`（公共 advisory lock 助手 `tryAdvisoryLock`，调度器、锁探测、启动自愈共用）与 `internal/etl/reap.go`（`SourceLockHeld` / `ReapInterruptedRuns`）；`internal/etl/sched.go` 的 `tryLock` 改为复用公共助手；`internal/etl/status.go` 的「运行中」判定改为锁感知并把残留状态归一为失败。
   - **启动流程**：`cmd/diting/serve.go` 在拉起 ETL 调度器之前执行一次启动自愈，收尾结果写启动日志。
   - **版本号**：服务对外版本号由 `0.8.0` 升级到 `0.8.1`（`cmd/diting/serve.go` 的 `appVersion`）。
   - **测试**：新增 `internal/etl/reap_test.go`（残留记录被收尾、别的实例持锁时不误伤、新鲜运行不收尾、保留原有错误原因、锁探测）；`internal/etl/status_test.go` 的「运行中」用例拆成「有实例持锁 → 运行中」与「无实例持锁 → 判为失败」两个；`internal/api/handlers_ops_test.go` 的 409 用例改为持锁场景，并新增「残留记录不再挡住手动触发」用例。
   - **文档**：`docs/deployment.md` 新增 §10.6「多实例部署与启动自愈」；README「运维与审计」补充「同步中」的判定口径与启动自愈说明。

### v0.8.0  2026-12-06

下线「合规导出」整个功能：导出接口、导出界面与字段映射模板存储一并移除，数据库不再保留导出模板表。
同时把 CNNVD 的手工导入通道接到管理端界面：运维页数据源表格里 CNNVD 那一行的操作由「同步」改为「导入」。

1. 添加了什么功能
   - **管理端「导入」通道**：`POST /api/v1/etl/sources/:name/import`（multipart/form-data，仅 admin，当前只支持 CNNVD）。管理员在运维页点「导入」→ 选官方 XML 包 → 上传即入库；上传带进度条，接口同步返回逐文件的统计（解析 / 新增 / 更新 / 失败 / 失败原因），单文件失败不影响其它文件。
   - **数据源能力标记**：`GET /api/v1/etl/sources` 的每项新增 `syncable` 与 `importable` 字段，界面据此决定显示「同步」还是「导入」；来源列表固定补出 CNNVD 这一行（从未导入过时也能看到导入入口）。

2. 修复了什么问题
   - 无（本次为功能下线 + 新增导入通道，不改变既有功能的运行行为）。

3. 修改或优化了那些东西
   - **后端**：删除 `internal/export` 包（字段映射解析、CSV/XLSX 输出、导出模板存储）、`internal/api/handlers_export.go`（`POST /api/v1/export` 与 `/api/v1/export/templates` 的三个接口）、`internal/search/export.go`（导出专用查询与行读取）；`api.Deps.ExportStore` 依赖与 `/api/v1/export` 路由组一并移除，审计动作常量 `export.run` / `export.template_update` 删除。
   - **后端（导入通道）**：新增 `internal/api/handlers_etl_import.go`（流式接收上传、边收边解析边入库，不落盘）；`POST /etl/sources/:name/sync` 对 CNNVD 明确拒绝并提示改用导入通道；`GET /etl/sources/:name/records` 放行 CNNVD（它靠导入通道入库，明细同样要能看）；新增审计动作 `etl.import_start` / `etl.import_end` / `etl.import_failed`；`ETL_IMPORT_ENABLED` 开关的实现上移到 `etl.ImportDisabled()`，命令行与界面共用同一把开关（关掉后两条通道同时失效）。
   - **前端**：删除管理界面「合规导出」页（`/admin/export`）与顶部导航中的同名入口，`web/lib/types.ts` 里的导出模板类型与 `EXPORT_FIELD_CATALOG` 字段目录一并删除。
   - **前端（导入通道）**：运维页新增「导入」按钮（隐藏 file input + `web/lib/api.ts` 的 `apiUpload`，基于 XHR 以获得上传进度）、上传进度条与导入结果弹窗（逐文件计数与失败原因）。
   - **数据库**：新增迁移 `0011_drop_export_templates.sql` 删除 `export_templates` 表（功能下线后该表不再有读写方）；同时提供手工升级脚本 `docs/db/2026-12-06-v0.8.0-drop-export-templates.sql`，两条路径幂等且可共存。
   - **版本号**：服务对外版本号由 `0.7.4` 升级到 `0.8.0`（`cmd/diting/serve.go` 的 `appVersion`）。
   - **构建**：`make test` 的 `go test` 超时放宽到 30m——绝大多数用例要在独立 schema 里跑真实迁移，慢机器上 `internal/api` 整包会顶到 go test 默认的 10m 上限而误报失败。
   - **文档**：README 能力概览、管理端页面表与「合规导出」章节同步删除；`docs/deployment.md` 第 19 节「合规导出（可选功能）」整节移除；`docs/DiTing-PRD.md` 中的合规适配要求与验收条目同步移除；`docs/etl/cnnvd.md` 增加「管理界面导入（运维页「导入」按钮）」一节。

### v0.7.4  2026-12-06

管理界面「MCP 令牌」页可用性修复：复制不再失败，并在创建后直接给出可粘贴的客户端配置 JSON。

1. 添加了什么功能
   - **客户端配置片段**：`POST /api/v1/mcp-tokens` 的响应新增 `mcp_url` 字段（MCP 端点完整地址，取自 `PUBLIC_ORIGIN`）。令牌创建成功后的对话框在令牌明文下方展示一段 `mcpServers` JSON（地址 + `Authorization: Bearer <令牌>`），可一键复制，合并进 `claude_desktop_config.json`、`.cursor/mcp.json` 等客户端配置即可接入。

2. 修复了什么问题
   - **HTTP 访问下复制一律失败**：令牌页直接调用 `navigator.clipboard.writeText`，而该 API 只在安全上下文（HTTPS 或 localhost）可用，通过内网 IP 以 HTTP 访问时必然抛错，复制按钮恒定失败。新增 `web/lib/clipboard.ts`：优先用 Clipboard API，失败时退回隐藏 textarea + `execCommand("copy")` 兜底，两条路都失败才提示手动选择文本；复制后还原用户原有选区。

3. 修改或优化了那些东西
   - **版本号**：服务对外版本号由 `0.7.3` 升级到 `0.7.4`（`cmd/diting/serve.go` 的 `appVersion`）。
   - **文档**：README「首次使用」一节去掉「令牌页是占位页」的过期说明，补上令牌页用法与客户端配置 JSON 示例。

### v0.7.3  2026-12-06

打通「打标签 → 打包 → 发布」的发布链路：新增 GitHub Actions 发布工作流，手动选标签打包成 GitHub Release，并自动只保留最近 3 个发布。

1. 添加了什么功能
   - **发布工作流** `.github/workflows/release.yml`：Actions 页面手动触发（`workflow_dispatch`），输入项有「发布标签」（留空自动取版本号最高的 `v*` 标签；填了不存在的标签会直接失败并列出全部可用标签）、「保留几个发布」（默认 3）、「同时删除旧标签」、「先建草稿」、「演练模式（只打印不改动）」。
   - **多平台打包**：以所选标签的代码为基准，构建 `linux/amd64`、`linux/arm64`、`darwin/amd64`、`darwin/arm64`、`windows/amd64` 五个平台的二进制（内嵌前端静态导出），每个平台一个独立压缩包（`tar.gz` / `zip`），内含二进制、LICENSE、README，并生成 `SHA256SUMS.txt` 校验和。
   - **发布说明自动取自 CHANGELOG**：从 `CHANGELOG.md` 抽取对应版本小节作为 Release 说明；取不到时退回 GitHub 自动生成的说明。
   - **旧发布自动清理**：发布后自动删除超出保留数量的旧 Release（草稿不参与排序也不被删除），可选择同时删除其 Git 标签。
   - **发布辅助脚本** `scripts/release.sh`：命令行交互式列出标签并选一个触发发布，支持 `--dry-run`、`--draft`、`--prune-tags` 与 `KEEP=n`。

2. 修复了什么问题
   - **二进制版本号无法随发布注入**：`cmd/diting/serve.go` 的 `appVersion` 原本是 `const`，`go build -ldflags "-X main.appVersion=..."` 对常量无效，发布出去的二进制只能带源码里写死的版本号。改为 `var` 后，打包时由标签注入版本号，与 Release 标签始终一致。

3. 修改或优化了那些东西
   - **版本号**：服务对外版本号由 `0.7.2` 升级到 `0.7.3`（`cmd/diting/serve.go` 的 `appVersion`），并打上 `v0.7.3` 标签。
   - **文档**：README 新增「发布流程」一节（工作流输入项、打包内容、命令行用法），`docs/deployment.md` §1.2 补充「二进制可从 GitHub Releases 下载并校验」说明。

### v0.7.2  2026-12-06

开源发布后的第一轮清理：把仓库里残留的内网地址全部换成 `127.0.0.1` 或文档用网段，公开仓库不再暴露自建环境的网络拓扑。

1. 添加了什么功能
   - 无（本次为文档与配置示例的脱敏，不改变任何功能行为）。

2. 修复了什么问题
   - **公开仓库暴露内网地址**：MIT 开源发布后，仓库中多处硬编码了自建环境的内网实例地址 `127.0.0.1`（`.env.example` 的 `DATABASE_URL`、`docs/deployment.md` 的部署形态表、`docs/etl/osv.md` 的压测口径、`docs/superpowers/` 下的设计与实施计划、`docs/db/*.sql` 的升级脚本注释、`internal/testsupport` 的夹具说明），公开可见等于暴露内部网络拓扑。现在统一替换为 `127.0.0.1`（实际地址以部署环境的 `.env` 为准），相关措辞同步调整。

3. 修改或优化了那些东西
   - **测试夹具**：`cmd/diting/main_test.go` 中用于验证「远程主机判定」的样例地址改用 RFC 5737 文档用网段 `192.0.2.10`（`10.0.0.1` 属通用私有网段，保留）——这两处必须是非本机地址，否则远程库守卫的用例就失去意义。
   - **示例占位**：`docs/deployment.md` 中「用 IP 访问」的示例改为 `http://<内网 IP>:9191`，不再给出具体网段写法。
   - **版本号**：服务对外版本号由 `0.7.1` 升级到 `0.7.2`（`cmd/diting/serve.go` 的 `appVersion`），并打上 `v0.7.2` 标签。

### v0.7.1  2026-12-06

谛听正式以 MIT 协议开源发布：仓库新增 LICENSE 文件，README 补充许可说明与许可证徽章，同步发布到 GitHub（sorchk/DiTing）。

1. 添加了什么功能
   - **MIT 开源许可**：新增根目录 `LICENSE` 文件（MIT License，Copyright © 2026 sorchk），明确使用、复制、修改、合并、发布、分发、再授权与销售的权利，以及保留版权声明的义务。
   - **README 许可说明**：把原先「内部项目，暂未指定开源许可」改为 MIT 协议说明，顶部新增许可证 / Go / Next.js 徽章。
   - **GitHub 仓库**：创建公开仓库 `sorchk/DiTing`，推送 `dev` 与 `master` 分支及版本标签。

2. 修复了什么问题
   - **CI 后端 lint 失败**：`go vet ./...` 报 `internal/web/web.go:23:12: pattern all:dist: no matching files found`——前端产物目录 `internal/web/dist/` 在仓库里是空的（`.gitignore` 把它整个排除，`.gitkeep` 也从未入库），`//go:embed all:dist` 在干净检出的仓库里匹配不到任何文件。现在把 `internal/web/dist/.gitkeep` 强制纳入版本管理，保证 embed 至少有一个匹配文件。
   - **CI 前端任务失败**：`安装 Node` 步骤报 `Unable to locate executable file: pnpm`——`setup-node` 开了 `cache: pnpm` 时要执行 `pnpm store path` 定位缓存目录，而 pnpm 是在它之后才通过 corepack 安装的。改为用 `pnpm/action-setup` 在 `setup-node` 之前装好 pnpm。
   - **CI 单元测试失败**：`TestRunSetupToken_RemoteRefused` 依赖「测试库部署在远程主机」这一环境事实——开发机的测试库在内网远程实例上，而 CI 的测试库在 127.0.0.1，远程库守卫因此不触发，命令成功返回，测试反而判定失败。现在把连接串显式换成远程主机名（守卫在建立连接之前判定目标是否本机），测试不再依赖部署拓扑。

3. 修改或优化了那些东西
   - **版本号**：服务对外版本号由 `0.7.0` 升级到 `0.7.1`（`cmd/diting/serve.go` 的 `appVersion`），并打上 `v0.7.1` 标签。
   - **CI**：GitHub Actions 的触发分支为 `main` / `master`，推送后会在 `master` 上自动跑后端（gofmt + go vet + 单元测试 + 构建）与前端（Radix 检查 + ESLint + 类型检查 + 静态导出构建）两条主线。
   - **.gitignore**：补充根目录 `/diting`（`go build` 直接产出的二进制），避免误提交。

### v0.7.0  2026-12-06

AVD（阿里云漏洞库）从「只抓首页 30 条」升级成真正的分页抓取：翻完 NVD 列表（43.8 万条）与非 NVD 列表（9.2 万条），条目上的 CVE 编号会被提取出来并按 CVE 归一合并，检索结果里可以直接从 CVE 钻到 AVD 详情、再从 AVD 钻回 CVE。

1. 添加了什么功能
   - **AVD 分页抓取**：新增 `/nvd/list`（43.8 万条 / 14593 页）与 `/nonvd/list`（9.2 万条 / 3075 页）两个列表，按 `nvd → nonvd` 轮流翻页；两个列表各抓一遍算一轮，跑完一轮收工（站点按披露时间倒序，新漏洞排在最前面，下次同步自然补上），单次同步封顶 2000 页（约 6 万条）；抓取进度（当前列表、页码、轮次）记在游标里，跨次续抓。
   - **纯 Go 风控签名**（`internal/etl/adapters/avd/waf`）：站点的分页列表挂了阿里云风控，未签名请求只会拿到 JS 挑战页。新包用纯 Go 复刻了签名算法（不引入浏览器、不引入 JS 引擎、不依赖 Cookie），704 组向量与站点脚本自身输出逐位对拍通过；签名失效时（拿到挑战页）重新计算并重试一次。
   - **CVE 提取与归一合并**：按可信度依次从「首列编号 → 关联 CVE 列 → 标题 → 整行正文」提取 CVE，命中来源记在原始 JSON 的 `cve_source` 里；拿到 CVE 的条目以 CVE 编号作主编号入库，与 NVD / cvelistV5 的同一条漏洞合并成一行，AVD 编号保留在来源明细中。
   - **检索结果可互相钻取**：检索结果新增 `sources`（来源名 + 源内编号）与 `ref_urls`（参考链接）字段；检索页详情弹窗把编号渲染成链接——AVD 编号跳阿里云漏洞库详情、CVE 编号跳 CVE 官方记录、GHSA 跳 OSV，并单列「参考链接」。REST 与 MCP 同步返回新字段。

2. 修复了什么问题
   - **AVD 每轮只同步 30 条**：适配器原先只请求一次首页（`https://avd.aliyun.com/`，服务端渲染的 30 行）且从不置 `etl.ExtraKeyMore`，管线窗口循环拿到「没有更多」就 break——每次同步都只拿到同一批最新 30 条，历史漏洞永远抓不到。现在改为分页翻页并正确推进游标。
   - **单条详情的来源列表恒为空**：`GetItem` 用入参 id 比 `vulnerability_id::text`，而入参可能是主编号（如 `CVE-2024-0001`），导致一条都匹配不上；改为用查到的行主键比对。

3. 修改或优化了那些东西
   - **适配器解析**（`internal/etl/adapters/avd/parse.go`）：改为按表头文字识别列语义（编号 / 名称 / 类型 / 时间 / CVE / 评分 / 状态），站点调整列序不会解析错位；占位文本（`N/A`、`暂无`、`-`）视为空值；CVSS 评分列同时给出定级。
   - **CVE 兜底匹配只看正文**：最后一级回退改为匹配整行的**纯文本**，不再匹配原始 HTML——链接地址与提示气泡里出现的 CVE 未必是本条漏洞的编号，误合并比漏关联危险。
   - **依赖**：没有新增第三方依赖（签名是纯 Go 实现）。
   - **测试**：新增风控签名差分对拍（704 向量）、适配器分页/翻页/续抓/失败退避用例、真实站点冒烟用例（`-tags live`）。
   - **文档**：重写 `docs/etl/avd.md`（抓哪些列表、风控签名原理、CVE 关联与钻取、失败策略），更新 `docs/deployment.md` 与 README 的 ETL 与检索说明。

### v0.6.4  2026-12-06

检索页不再要求「必须填条件」：什么都不填也能看到最近更新的漏洞；另外补上按漏洞 ID 精准查询与按数据来源检索。

1. 添加了什么功能
   - **无条件检索**：不填任何条件时返回最近更新的漏洞（默认按发布时间倒序）；进页面自动加载一次，不用先点「检索」。
   - **按漏洞 ID 精准查询**：新增「漏洞 ID」输入框，支持规范编号（CVE- / CNNVD- / CNVD-）、数据源自己的编号（如 GHSA-xxxx、GO-2022-0387）与内部 UUID，大小写不敏感。
   - **按数据来源检索**：新增「来源」下拉（cvelistv5 / NVD / OSV / AVD / CNNVD / CNVD），大小写不敏感；也可以直接填来源编号。NVD 等来源的历史记录已合并为重复条目（状态 rejected），默认不展示，勾选「已撤回漏洞」可见。
   - **REST 与 MCP 同步**：`POST /api/v1/vulnerabilities/search` 与 MCP 工具 `search_vulnerabilities` 新增 `id`、`source` 入参；不再返回「检索条件不能为空」的 400。

2. 修复了什么问题
   - **空条件被拒**：`software_name` 与 `keyword` 都为空时接口直接 400，用户连「看看最近有什么漏洞」都做不到；现在空条件是合法请求。

3. 修改或优化了那些东西
   - **默认排序**：检索默认排序由「CVSS 降序」改为「发布时间降序」（REST / MCP / 界面三处口径一致），与「无条件时看最近更新」的语义一致。
   - **性能**：
     - 无条件检索走 `published_at` 索引快路径（`published_at IS NOT NULL` + `ORDER BY published_at DESC`），真库 68 万行下当页取数由 719ms 降到 2ms；
     - 总数统计从窗口函数 `count(*) OVER ()` 改为独立查询并与列表查询并行发起（窗口函数要把整表物化到磁盘，真库实测 2.3s）；
     - 按漏洞 ID 查询用 `UNION` 形态的命中集合 CTE，而不是 `OR` 条件（`OR` 会退化成全表扫描，真库 598ms → 14ms）。
     - **来源过滤改用索引探针**：新增迁移 `0010_vuln_sources_source_index.sql`（索引 `idx_vuln_sources_source_vuln ON vulnerability_sources (source, vulnerability_id)`），来源过滤从 `IN (子查询)` 改成 `EXISTS` 半连接，真库 68 万行下按来源取当页由 1823ms 降到 49ms；来源过滤的总数统计（半连接计数）由 2358ms 降到 1406ms。
     - **按时间排序的索引快路径扩展到来源过滤**：来源过滤 + 发布时间倒序时，列表查询走 `idx_vuln_sort_published` 有序扫描 + 新索引逐行探针，不再对整表排序。
   - **测试**：新增/改写空条件、按漏洞 ID、按来源三组用例（service / http / api 三层）；迁移侧新增来源过滤索引的断言。
   - **文档**：README 补「漏洞检索」小节，写清各检索条件的口径；新增 `docs/db/2026-12-06-v0.6.4-vuln-sources-source-index.sql` 人工升级脚本。

### v0.6.3  2026-12-06

给数据库里的全部表与字段补上中文注释：以前看库只能看到字段名，不知道这一列是什么口径、现在把「表的职责」「字段的语义、取值范围与关键约定」固化到数据库自身，查库时直接可见。

1. 添加了什么功能
   - **表注释**：15 张表全部补上表级注释，说明表的职责（例如 `vulnerabilities` 是「多源归一化合并后的漏洞主表」，`system_settings` 是「系统设置项键值表」）。
   - **字段注释**：129 个字段全部补上列级注释，写明语义与取值约定（例如 `severity` 取值为 critical/high/medium/low/unknown、`auth_level` 取值为 password/password+otp/password+passkey/passkey/recovery、`system_settings.value` 在 `is_secret` 为真时存的是 AES-GCM 密文）。

2. 修复了什么问题
   - 暂无（本次为纯新增功能）。

3. 修改或优化了那些东西
   - **新增迁移 `0009_table_comments.sql`**：`COMMENT ON` 天然幂等，可重复执行；目标 schema 沿用迁移 0008 的口径（以 `system_settings` 反查 `search_path` 中第一个拥有该表的 schema），避免 `search_path` 含 `public` 时误伤同名表。
   - **存在性判断**：表与列都先判断存在性再写注释，不同部署库的列集合有出入时（例如手工执行过基线脚本的库已删掉 `sessions.user_id` / `audit_logs.user_id`）跳过而不是让迁移失败。
   - **测试**：新增 `TestMigrate_AddsChineseTableAndColumnComments`，锁住「表与列必须有中文注释」；`docs/db` 升级脚本纳入既有的两条一致性测试（结构比对、逐字比对）。
   - **文档**：新增 `docs/db/2026-12-06-v0.6.3-table-comments.sql` 人工升级脚本。

### v0.6.2  2026-12-06

给同步运维页的「累计条数」加了明细下钻：这个数字是抓取条数的累加值，看不出到底对应哪些漏洞，现在点一下就能翻明细。

1. 添加了什么功能
   - **数据源明细窗口**：同步运维页「累计条数」数字改为可点击，弹出该来源已入库的漏洞明细（编号、源内编号、名称、等级、状态、发布时间、最后修改时间）。
   - **分页**：明细按每页 20 条分页，底部显示「第 X / Y 页 · 共 N 条」与上/下一页按钮；翻页只查当前页，不做全量导出。
   - **模糊搜索**：支持按名称或编号搜索（规范编号如 CVE-2024-1234、来源自己的编号、漏洞名称），关键字按空白拆词、每个词都要命中其一，大小写不敏感，与检索模块口径一致。
   - **按漏洞时间排序**：支持按发布时间、最后修改时间升降序排序。
   - **后端接口**：新增 `GET /api/v1/etl/sources/:name/records`，返回 `{items,total,page,page_size}`；仅管理员可用，只允许查询已启用的来源。

2. 修复了什么问题
   - 暂无（本次为纯新增功能）。

3. 修改或优化了那些东西
   - **查询性能**：排序拆成两段——先取「排序字段有值」的行（能走 `published_at` 索引，OSV 首屏约 13 毫秒，而直接写 `ORDER BY published_at DESC NULLS LAST` 要全量排序、约 4.4 秒），不够一页再补「排序字段为空」的行排最后（等价于 `NULLS LAST`，且不丢行不重复）；总数单独统计：没有关键字时只扫 `vulnerability_sources`（不 join 漏洞表），有关键字时一趟 `count(*) FILTER (...)` 同时算出总数与分段条数。
   - **排序安全**：排序字段与方向走白名单校验，不把用户输入拼进 `ORDER BY`；关键字里的 `%`、`_`、`\` 统一转义后按字面量匹配。
   - **测试**：新增明细查询与接口的单元测试（过滤、搜索、分页、排序、非法排序字段、无时间记录排最后）。
   - **前端**：明细窗口用 Base UI 的 Dialog/Select/Table，未引入新的 UI 依赖；关键字输入按回车或点「搜索」才发请求，避免每敲一个字就查一次大来源。
   - **口径说明**：明细条数是实际落库行数，与「累计条数」（抓取条数的累加值）可能不等，界面分别标注。
   - **文档**：README 的运维页接口说明补充明细接口。

### v0.6.1  2026-12-06

把 Passkey（WebAuthn）整套补齐：注册、作为第二因子登录、免密登录（可发现凭据）、删除，PRD 验收表 M1.5-02～04 全部落地。协议栈用 github.com/go-webauthn/webauthn v0.18.2，凭据列表仍存 `system_settings` 的 `auth.passkeys`，WebAuthn 挑战态存 `auth_challenges.state`（不需要新增表结构与迁移脚本）。

1. 添加了什么功能
   - **Passkey 注册**：个人中心新增「Passkey」页签，可注册多条凭据并逐条命名（默认名「Passkey N」），列表显示注册时间、最近使用时间与备份状态；浏览器不支持 WebAuthn 或服务端未启用时只隐藏入口，不影响其它设置。
   - **Passkey 免密登录**：登录页新增「使用 Passkey 登录」，走可发现凭据模式（`allowCredentials` 留空，由浏览器让用户从本机已注册的 Passkey 里挑一个），校验通过直接建立 `auth_level=passkey` 的会话。
   - **Passkey 作为第二因子**：密码校验通过后若系统已注册过 Passkey，`available_factors` 追加 `"passkey"`，第二步可选择用 Passkey 验证，建立 `auth_level=password+passkey` 的会话。
   - **Passkey 删除**：删除需同时提供当前密码与该凭据的一次有效断言（先调 `POST /profile/passkeys/reauth` 拿挑战，断言通过后再删），缺一不可；删除后写审计 `auth.passkey_delete`。
   - **克隆检测**：每次验证后比较 `sign_count`，新值不大于旧值（且不都是 0）即视为疑似克隆，写审计 `auth.passkey_clone_suspected` 并拒绝登录，要求重新注册。
   - **能力探测**：新增公开接口 `GET /api/v1/auth/passkey/status`（返回 `available` / `rp_id` / `reason`），登录页据此决定是否显示 Passkey 入口。

2. 修复了什么问题
   - 修复 `POST /auth/login/passkey/options` 与 `/auth/login/passkey/verify` 长期返回 501 `not_implemented` 的问题：两个入口改为真实实现。
   - 修复 WebAuthn 校验会因凭据缺少备份标志而误判失败的问题：`auth.passkeys` 的每条凭据补上 `backup_eligible` / `backup_state` / `user_verified` 三个标志位，校验时与认证器回报值一致比对。
   - 修复第二因子场景下 Passkey 校验通过后原登录挑战仍可被复用（等于绕过 Passkey 去走验证码登录）的问题：Passkey 挑战里记录第一因子挑战 ID，校验通过后一并消费。

3. 修改或优化了那些东西
   - **依赖**：新增 github.com/go-webauthn/webauthn v0.18.2（含 fxamacker/cbor、go-webauthn/x、go-viper/mapstructure、google/go-tpm、tinylib/msgp、x448/float16、philhofer/fwd 等间接依赖）。
   - **配置**：`WEBAUTHN_RP_ID` 配成 IP 时服务照常启动但自动关闭 Passkey（浏览器要求 RP ID 必须是域名），关闭原因由 `/auth/passkey/status` 给出；`WEBAUTHN_RP_ORIGIN` 与 `PUBLIC_ORIGIN` 不一致仍在启动时报配置错误。
   - **用户验证口径**：免密登录要求断言的 UV 标志为真（Passkey 是唯一凭据，必须完成用户验证）；作为第二因子时密码已验证过，允许仅用户在场（UP）。
   - **前端**：登录页与个人中心接入浏览器原生 `navigator.credentials`，不引入第三方认证 UI 库；新增 `web/lib/passkey.ts` 负责 base64url 与 ArrayBuffer 的转换。
   - **文档**：PRD 验收表勾选 Passkey 四项、技术栈与附录 B5 同步为 go-webauthn；前端文档的「还没做的部分」清掉 OTP/恢复码/Passkey 三条；部署文档补充 Passkey 不可用的排查口径；新增设计文档 `docs/superpowers/specs/2026-12-06-diting-passkey-design.md`。

### v0.6.0  2026-12-06

把二次因子认证（TOTP 动态口令 + 一次性恢复码）搬进单用户模式：账号没有独立的用户表，认证状态全部落在 `system_settings` 的 `auth.*` 键里，登录第一步只输密码，第二步按需校验动态口令或恢复码。

1. 添加了什么功能
   - **TOTP 动态口令**：RFC 6238 标准，6 位数字、30 秒窗口、±1 步长容差；在个人中心用当前密码换取密钥与 `otpauth://` 二维码，扫一次并输入一次有效动态口令后才算启用（`auth.otp_enabled`），启用时一并生成 8 组恢复码。
   - **一次性恢复码**：8 组 `XXXX-XXXX` 格式（去掉容易混淆的 0/O/1/I/L），只以 SHA-256 摘要存储（`auth.recovery_codes`），明文仅在启用或重新生成时展示一次；用掉即失效，可整组重新生成。
   - **二次因子登录流程**：密码正确后若已启用 TOTP，返回 `need_second_factor` 与 `challenge_id`、`available_factors`，登录页在同页切换到第二步（动态口令 / 恢复码两种表单）；challenge 一次性消费、5 分钟有效。
   - **个人中心安全设置**：改密码（启用 TOTP 时要过一次第二因子）、OTP 扫码绑定与停用、恢复码查看与重新生成。

2. 修复了什么问题
   - 修复二次因子相关代码仍依赖已删除的 `users` / `user_passkeys` / `user_recovery_codes` 表而导致无法编译运行的问题：认证状态改读写 `auth.otp_enabled` / `auth.otp_secret` / `auth.otp_confirmed_at` / `auth.passkeys` / `auth.recovery_codes`。
   - 修复恢复码校验口径不一致的问题：生成、存储与校验统一先归一化（去分隔符、转大写）再哈希，避免用户手输小写或漏打连字符时校验失败。
   - 修复二次因子接口与真实现重复注册路由的问题（会导致服务启动 panic）。

3. 修改或优化了那些东西
   - **认证状态存储**：`auth.otp_secret` 走既有密文信封格式加密存储，`auth.recovery_codes` 与 `auth.passkeys` 以 JSON 数组存；账号相关代码不再传递用户 id，会话创建接口简化为 `Create(ctx, level, ip, ua)`。
   - **接口契约**：登录统一返回 `need_second_factor`（不再有 `requires_second_factor`），二次因子通过后返回 `ok`/`username`/`auth_level`；个人资料更新只改显示名称（单用户模式无邮箱）。
   - **前端**：登录页去掉用户名输入框、保留「DiTing」标识与两步验证界面；个人中心去掉邮箱与角色徽章，接入真实的 OTP 与恢复码接口。
   - 文档同步更新 README、PRD（2.3 认证与账号体系）与部署文档。

### v0.5.0  2026-12-06

把谛听从「多用户」改成「单用户」：系统里只有一个身份，没有用户表、没有账号列表、登录也不用填用户名；账号状态（密码、锁定、OTP、Passkey、恢复码）统一放进 `system_settings` 这张通用 KV 表里，表的元数据由代码里的目录（catalog）提供，前端按元数据自动渲染设置页。

1. 添加了什么功能
   - **通用 KV 存储表**：沿用并扩展 `system_settings`（新增 `name`/`value_type`/`default_value`/`description`/`group_name`/`is_secret`/`is_readonly`/`sort_order` 七列与 `idx_system_settings_group` 索引），值列保持 JSONB，未设置用 JSON null 表示；敏感项沿用现有 `{"enc":true,"data":"<base64>"}` 信封加解密格式，密钥沿用 `OTP_ENCRYPTION_KEY`。
   - **元数据目录**：新增 `internal/settings/catalog.go`，登记全部 29 个键（auth / embedding / rerank / ai / etl 五组）的名称、说明、类型、只读标记与排序；服务启动时 `settings.EnsureCatalog` 把目录同步进表里，作为键位元数据的唯一来源。
   - **类型化读写**：新增 `GetString`/`GetBool`/`GetInt`/`GetJSON`/`Items`/`Delete`；值为 JSON null 的敏感项不会被误当成密文解密（不会出现「密文长度不合法」）。
   - **系统初始化页**（`web/app/setup/page.tsx`）：首次启动用初始化令牌设定显示名（默认 **DiTing**）与密码；已初始化的系统再访问会提示「系统已初始化」。
   - **设置接口与设置页**：`GET /api/v1/settings` 返回按分组的键位元数据（字段全 snake_case，敏感项只给 `configured`/`hint`），`PATCH /api/v1/settings` 按 key 更新（null 表示清除该项、回到环境变量口径），`POST /api/v1/settings/test` 做 embedding / rerank 连通性测试；前端 `/admin/settings` 按元数据自动渲染（字符串/数字/布尔/JSON 各对应一种控件，敏感项只显示输入框与提示，只读项禁用并说明来源）。
   - **数据库迁移**：`0007_single_user_settings`（扩容 `system_settings` + 把 `users`/`user_passkeys`/`user_recovery_codes` 的数据搬进 `auth.*` 键 + 审计表加 `username` 列）、`0008_drop_users`（删除三张用户表并摘除用户外键约束），并提供对应的 `docs/db` 升级脚本与回滚脚本。
   - **与 M2 向量能力合并**：本版本与 v0.4.0 的向量能力（语义检索、重排、合规导出、运维与审计页面）合并发布，两侧功能同时可用；迁移编号 0006/0007/0008 各有不同文件名、互不冲突。

2. 修复了什么问题
   - 修复登录接口把「用户不存在」与「密码错误」区别对待的问题：单用户模式下登录只回 `invalid_credentials`，不再泄露账号是否存在。
   - 修复审计日志依赖 `audit_logs.user_id` 外键导致无法在无用户表结构下写入的问题：改为写 `username`（系统触发写 `system`），并加 `idx_audit_logs_username_time` 索引。
   - 修复迁移脚本被 DBA 手工执行后再跑 `diting migrate` 会失败的问题：`0007` 里的改列语句与 `0008` 里的删表语句都改成先探测对象是否存在再执行。

3. 修改或优化了那些东西
   - **账号与会话**：删除 `users`、`user_passkeys`、`user_recovery_codes` 三张表以及 `/api/v1/users` 路由组与前端用户管理页（`requireAdmin` 中间件保留但单用户模式下恒放行）；会话不再携带用户 id；账号锁定与登录失败计数改读写 `auth.failed_login_attempts` / `auth.locked_until`（RFC3339 UTC），IP 维度限流逻辑不变。
   - **登录与初始化接口**：`POST /api/v1/auth/login` 只收 `{password}`；`POST /api/v1/setup` 收 `{password,display_name,bootstrap_token}`；`GET /api/v1/auth/me` 返回 `username`/`display_name`/`must_change_password`/`otp_enabled`/`passkey_count`/`last_login_at`/`created_at`；二次因子四个接口（OTP / Passkey / 恢复码）已就位但返回 501 `not_implemented`，密钥与凭证的存储位已预留。
   - **命令行**：`diting admin reset-password` 不再接受用户名参数（重置系统唯一用户并撤销其会话）；`diting mcp-token create` 去掉 `--user` 参数；`diting setup-token` 的判据改为「系统是否已初始化」。
   - **前端**：登录页去掉用户名输入框；新增初始化页；个人中心去掉邮箱与角色徽章；导航去掉用户管理入口；`SessionUser` 类型随之调整。
   - 文档同步更新 README、PRD（2.3 认证与账号体系、5 数据库表结构）、前端说明文档与本次设计文档。
### v0.4.0  2026-12-06

补齐 M2 的向量能力：库里有向量列与 HNSW 索引、有可消费的向量队列与回填命令、检索能在纯工程结果上叠加语义召回，并在任何一环不可用时自动降级并显式标记原因。

1. 添加了什么功能
   - **向量列与维度迁移 `0007_embedding_vectors`**：`vulnerabilities` 增 `embedding vector(1024)` / `embedding_model` / `embedded_at` 三列，建 HNSW 索引 `idx_vuln_embedding`（`vector_cosine_ops`，m=16 / ef_construction=64），并新增 `embedding_meta` 表记录维度与模型口径（启动校验与换维度操作都以它为准）。对应升级脚本 `docs/db/2026-12-05-v0.4.0-embedding-vectors.sql`。另建 `idx_vuln_embedded_at` 支撑回填进度统计。
   - **Embedding 客户端 `internal/embedding`**：OpenAI 兼容 `POST {base}/v1/embeddings`，Bearer 认证、按 `index` 还原输入顺序、逐条校验维度，超时与 HTTP 错误分别归类（`ErrTimeout` / `ErrDimensionMismatch` / 服务端错误原文透出）。地址与模型缺失时返回 `ErrNotConfigured`，不 panic。
   - **向量待办 worker `internal/vector`**：按 `SELECT ... FOR UPDATE SKIP LOCKED` 取批（默认 32 条）、批量送向量服务、逐条写回；失败重试上限 3 次后标记 `failed` 并记录原因，不阻塞同批其他记录；整批失败统一回队而不是逐条放大故障。
   - **向量回填命令 `diting embedding backfill`**：先把 `embedded_at IS NULL` 的漏洞补进待办队列（可重入，已算过的不重复排队），再按 `--batch` / `--workers` / `--limit` 消费，实时打印吞吐；支持 `Ctrl-C` 中断后继续。
   - **运维接口 `GET /api/v1/etl/backfill`**（仅 admin）：返回 `total / pending / processing / done / failed / embedded / model / dim / ready`，`ready` 即「pending 与 processing 均为 0」（D19 的发布前检查口径）。
   - **语义检索与融合（M2-03）**：`search.Query` 增 `EnableSemantic`，`search.Service` 增 `NewWithEmbedder`。查询文本取 `software_name + version`（或 keyword），走 pgvector `<=>` 余弦 top-50 召回；融合口径是**结构化命中优先、向量结果补充召回**——补充项追加到当页尾部且 `version_match` 标 `unknown`（没有经过版本判定就不声称命中）。
   - **降级标记（M2-04）**：未配置向量服务 → `embedding_not_configured`；服务异常 → `embedding_unavailable`；超时 → `embedding_timeout`；`embedding_jobs` 里还有 pending/processing（首次全量回填未完成）→ `embedding_rebuilding`。四种情况都只降级、不报错，结构化结果照常返回；`enhancement_status` 在语义生效时为 `embedding`。
   - **MCP 工具完整实现（M2-05）**：`search_vulnerabilities` 的 `enable_semantic` 真正生效（此前只校验不使用）；`tools/call` 的 `_meta` 回填本次检索的真实增强状态（`com.diting/enhancement-status` / `degraded` / `degraded-reason`），不再固定 `none`；工具调用审计补上 `duration_ms` 与结果数，满足「可查到令牌与耗时」。
   - **前端检索页（M2-08）**：查询面板增加「语义检索」开关，随请求传 `enable_semantic`；增强状态与降级原因沿用既有徽标与横幅展示。
   - **换维度重建（M2-09 / C8）**：新增 `diting embedding rebuild [--dim <维度>]`。重建会丢弃全部已有向量、把 `vulnerabilities.embedding` 改成 `vector(N)`、重建 HNSW 索引并把 `embedding_jobs` 重置为 pending；维度默认取系统设置 `embedding.dim`。重建全程用会话级 advisory lock 串行化，两个重建不会互相把索引删掉。服务启动时额外做维度一致性检查：设置/向量服务的维度与数据库列维度不一致时打印告警并提示重建命令（不拦启动，检索仍可降级为纯工程模式）。
   - **同步运维接口（M3-04）**：`GET /api/v1/etl/sources`（仅 admin）返回各来源的启用状态、最近同步状态/时间/条数与最近一次同步的抓取-入库-失败计数；`POST /api/v1/etl/sources/{name}/sync` 手动触发同步，**异步**执行、接口立即返回 202，已在跑返回 409，未启用返回 400。触发与结果都会写审计事件（`etl.sync_start` / `etl.sync_end` / `etl.sync_failed`），详情里带 `trigger=manual`。
   - **审计日志只读查询（M3-04 / D15）**：`GET /api/v1/audit-logs`（仅 admin）支持按用户、MCP 令牌、动作、时间范围过滤并分页（默认 50 条/页，上限 200）；列表用 LEFT JOIN 取用户名与令牌名，**用户或令牌被删除后记录仍然可查**。
   - **健康检查**：`GET /healthz`（不鉴权，供反向代理与容器探针）返回 `status` 与数据库连通性，数据库不可用时返回 503。
   - **前端运维与审计页（M3-04）**：`/admin/etl` 由占位页换成真实页面——数据源状态表（启用/最近状态/最近开始/最近成功/累计条数/最近一次结果）+ 手动同步按钮 + 失败原因横幅 + 向量回填进度卡片；`/admin/audit` 由占位页换成审计查询页——动作与时间范围过滤、事件表格、分页。
   - **MCP 令牌管理接口（M1.5-08）**：`GET /api/v1/mcp-tokens` 列出令牌（含前缀、创建者、最近使用时间、吊销状态）；`POST /api/v1/mcp-tokens` 创建令牌，**明文只在创建响应里出现一次**（库里只存 SHA-256 摘要与可公开前缀）；`POST /api/v1/mcp-tokens/{id}/revoke` 吊销令牌。三者均仅 admin，创建与吊销都写审计事件（`mcp.token_create` / `mcp.token_revoke`）。
   - **系统设置接口（M1.5-10）**：`GET /api/v1/settings` 返回设置目录（项目、说明、类型、生效值、来源）；`PATCH /api/v1/settings` 按 key 更新，**null 表示清除该项并回到环境变量口径**；`POST /api/v1/settings/test` 做连通性测试（`embedding` / `rerank`），真的发一次请求并回显维度与耗时。敏感项（`embedding.api_key` / `rerank.api_key`）存库加密，接口只回显「是否已配置」与末尾提示，**不回显明文**。设置项目录集中在 `internal/settings/catalog.go` 一处，后端只接受目录内的 key，`embedding.dim` 标记为只读（改维度必须走重建，C8）。
   - **前端 MCP 令牌页与系统设置页（M1.5-08 / M1.5-10）**：`/admin/tokens` 由占位页换成真实页面——令牌列表（名称/前缀/创建者/最近使用/状态）+ 创建对话框 + 一次性展示明文的对话框（带复制按钮）；`/admin/settings` 由占位页换成按分组（向量服务/重排服务/AI 代理/数据同步）分组的设置表单，支持保存、清除单项与连通性测试。
   - **向量任务失败退避（迁移 `0008_embedding_retry_backoff`）**：`embedding_jobs` 增 `available_at` 列，失败任务写入「下次可见时间」，退避未到期的任务不会被再次捞出。对应升级脚本 `docs/db/2026-12-06-v0.4.0-embedding-retry-backoff.sql`。
   - **失败任务重排**：`diting embedding backfill --retry-failed` 把已判失败的记录（以及卡在 `processing` 超过 10 分钟的僵死记录）放回待办队列并清零重试次数；`--backoff` 控制退避时长（默认 10 秒）。
   - **部署文档 `docs/deployment.md`（M3-05）**：一份让内网运维独立上线的完整手册——单端口单进程形态与资源基线、数据库与扩展前置条件（`pg_trgm` 必装、`vector` 需超级用户装）、完整环境变量清单（按服务/WebAuthn/数据库/MCP/AI/ETL 分组，标注默认值与是否必填）、首次部署八步（迁移 → 初始化令牌 → 建首个管理员 → 起服务 → 反代 → 验收）、Nginx 反代示例（含 SSE 需要的 `proxy_buffering off`）、固定域名与 WebAuthn 的硬约束、初始化令牌与 `diting admin reset-password` 两条破窗通道、MCP 静态 Bearer Token 的配置方式与「不是 OAuth 2.1」的说明、ETL 自动同步与 CNNVD 手工通道、语义检索配置与回填/重建操作、**实测磁盘预算**（整库 6.7GB，向量列 4.1KB/行、全量约 2.8GB，HNSW 索引预估 4–5.5GB，建议预留 25GB）、**审计表容量估算**（300–600B/行，按 100/1000/10000 条每天给出年/五年占用与归档 SQL）、备份恢复流程（含恢复后复查清单）、监控项、升级流程、故障排查表与上线安全清单。文档里对**尚未上线的部分直接写明现状**（TOTP/Passkey/恢复码未实现、AVD 适配器未实现故 `ETL_AVD_ENABLED` 当前无效、Rerank 功能未上线），不做模糊表述。

   - **合规导出接口与界面（M3-03）**：`POST /api/v1/export`（仅 admin）按与检索一致的筛选条件导出漏洞清单，输出 CSV（带 UTF-8 BOM，Excel 直接打开不乱码）或 Excel（.xlsx，单表），**流式输出**（边读库边写，不把整份结果拼进内存），单次行数上限 50,000，**命中超过上限时明确报错并提示缩小筛选条件，不静默截断**（对外报送的清单少一段是事故）。筛选条件与检索共用同一套产品/版本口径，因此「检索得到就能导出」。导出行为写审计事件（`export.run`），详情含格式、行数与列清单。
   - **导出字段自定义映射**：`columns` 支持两种形态——对象 `{"目标列名": "源字段路径"}`（列顺序按目标列名排序，保证同样输入得到同样输出）与数组 `[{"target": ..., "field": ...}]`（用户自定列顺序）。可映射的源字段共 18 个（公开编号、内部主键编号、标题、描述、等级、CVSS v3/v4 分值、发布时间、修改时间、记录状态、漏洞类型、CWE、参考链接、来源编号、CVE/CNNVD/CNVD 编号、受影响产品）。
   - **编号可追溯**：`public_id` 遵循设计文档 §6.4 的裁定——**命名空间形态（`<来源>:<编号>`）不是公开编号，导出时取空**，其余原样给出；各来源的源内编号另出 `source_ids` 列（`来源:源内编号`），并单独给出 CVE/CNNVD/CNVD 编号列。
   - **导出模板管理**：`export_templates` 表已有字段映射的落库位置，本次接上接口——`GET/POST /api/v1/export/templates` 列出与新建模板（同名冲突返回 409），`DELETE /api/v1/export/templates/{id}` 删除；导出时用 `template_id` 引用模板，模板里的字段映射与默认格式一并生效。
   - **前端合规导出页**：`/admin/export` 新增——筛选表单（产品、版本、关键字、等级、发布时间区间、是否含已撤回）、输出格式切换、导出列勾选、模板选择与模板管理（新建/删除），导出结果直接作为文件下载。
   - **AVD 数据源适配器（M3-02）**：`internal/etl/adapters/avd` 抓取阿里云漏洞库首页的公开列表（服务端渲染表格），只取列表页核心字段——AVD 编号、标题、CWE、发布日期、关联 CVE；有关联 CVE 时以 CVE 作为规范 ID，没有时回退到 AVD 编号（C1 回退链）。不引入 HTML DOM 解析依赖，按「行 → 单元格」正则取字段。
   - **AVD 默认关闭、失败静默跳过**：按设计文档 §10 的定位，AVD 是可选补充源——抓取失败、站点返回非 200、页面结构变化导致解析不到记录，都**不报错、不影响其它来源**，本轮该源贡献 0 条；但「静默」不等于「不可见」，失败原因会写进 `sync_state.cursor` 的 `avd_note`，运维在来源状态里能看到。开关在系统设置里（`etl.avd_enabled` / 环境变量 `ETL_AVD_ENABLED`），抓取周期独立可配（`etl.avd_crawl_interval`，默认 24h）。
   - **AVD 抓取周期与手动触发**：定时调度按抓取周期决定这一轮是否打扰对方站点；管理员在运维界面手动点同步、或 `diting sync --source avd` 时**不受周期限制**（用上下文标记 `etl.WithManualTrigger` 区分手动与定时两条路径）。运维来源列表也会把开启后的 AVD 列出来并允许手动触发。
   - **AVD 说明文档 `docs/etl/avd.md`**：写清它为什么默认关闭、怎么打开、抓到哪些字段、失败会怎样，以及站点分页列表有反爬保护（只有首页可稳定抓取）这个已知限制。
   - **重排服务客户端 `internal/rerank`**：OpenAI 兼容 `POST {base}/v1/rerank`（地址已带 `/v1` 时只追加 `/rerank`），请求体 `{"model","query","documents"}`，响应 `{"results":[{"index","relevance_score"}]}`；返回的分数与传入文档**顺序一一对应**（调用方不需要理解服务端的 index 字段）。地址或模型缺失时返回 `ErrNotConfigured`，超时归类为 `ErrTimeout`，HTTP 错误带上服务端原文。地址、令牌、模型、超时、代理优先取系统设置，缺失时回落到环境变量（`RERANK_BASE_URL` / `RERANK_API_KEY` / `RERANK_MODEL` / `RERANK_TIMEOUT`）。
   - **重排接入检索（M3-01）**：`search.Query` 增 `EnableRerank`，`search.Service` 增 `NewWithEnhancers(pool, embedder, reranker)`。重排**只对当页候选**做排序，不改变 `total` 语义，也不引入第二套排序逻辑：按分数降序稳定重排（同分保持原序，避免刷新时顺序乱跳）。送入模型的文档是「标题 + 描述」并截断到 512 字符，查询文本与语义检索同口径（`software_name + version` + `keyword`）。
   - **重排降级标记**：未配置重排服务 → `rerank_not_configured`；超时 → `rerank_timeout`；服务端异常或分数条数对不上 → `rerank_error`。三种情况都只降级、**保留原排序**并照常返回结果，绝不让检索整体失败。`enhancement_status` 在只有重排生效时为 `rerank`，语义与重排都生效时为 `embedding_rerank`。
   - **重排的 3 秒硬上限**：检索侧对重排调用强制 3 秒超时（设计文档 G3）。设置页的 `rerank.timeout` 只影响连通性测试与客户端自身超时，两者取更短者生效——超过 3 秒的重排对同步检索没有意义，宁可保留原排序并降级。
   - **REST 与 MCP 口径一致**：`POST /api/v1/vulnerabilities/search` 支持请求体与查询参数 `enable_rerank`；MCP 工具入参 `enable_rerank` 真正生效（此前只校验不使用）。
   - **前端检索页（M3-01）**：查询面板增加「结果重排」开关；增强状态徽标补齐「语义检索 / 结果重排 / 语义检索 + 结果重排」，降级横幅改为按原因显示中文说明（不再直接显示英文原因码）。
   - **TOTP 动态口令与恢复码（M1.5-01）**：自实现 RFC 6238 的 TOTP（不引第三方依赖），密钥用系统设置的加密信封加密落库；启用流程是「当前密码 → 生成密钥与二维码 → 输入一次有效动态口令确认」，**确认与生成 8 组恢复码在同一事务内完成**，避免出现「已启用但没有恢复码」的中间态。恢复码用 Crockford 字母表（去掉易混的 I/L/O/U）、格式 `XXXX-XXXX`、只存 SHA-256 摘要，**只在生成时展示一次，之后无法再查看**。
   - **二次因子登录流程（M1.5-05）**：密码校验通过后，如果账号启用了二次因子，**不建立会话**，改为签发 5 分钟有效、一次性消费的 challenge（`auth_challenges` 表），返回 `requires_second_factor` / `challenge_id` / `available_factors`；用户再用动态口令（`POST /auth/login/otp`）或恢复码（`POST /auth/login/recovery`）完成验证后才建会话，会话记录本次的认证级别（`password` / `password+otp` / `recovery`）。两个入口都能消费同一个 challenge——凭哪种因子由用户自己选，各自校验自己的凭据。
   - **个人中心 API（M1.5-06）**：`GET /api/v1/profile/factors` 返回二次因子状态（是否启用 OTP、剩余恢复码数量）；`POST /api/v1/profile/otp/setup` 生成密钥与 `otpauth://` URI；`POST /api/v1/profile/otp/confirm` 确认启用；`POST /api/v1/profile/otp/disable` 停用（需当前密码 + 动态口令）；`POST /api/v1/profile/recovery/regenerate` 重新生成恢复码；`PATCH /api/v1/profile` 修改显示名称与邮箱（需当前密码）。**启用 TOTP 后，改密码也必须再过一次第二因子**——否则拿到会话的人改掉密码就能把原主锁在门外。
   - **前端登录页与个人中心（M1.5-07）**：登录页在密码校验通过后若需要二次验证，自动切到「动态口令 / 恢复码」步骤（口令用 `input-otp` 组件，恢复码给一次性输入框），不再出现「接口待实现」的占位页；个人中心把 OTP 与恢复码页签从占位换成真实界面——扫码绑定（二维码用 `qrcode` 渲染 `otpauth://` URI）、确认启用、停用、重新生成恢复码、修改显示名与邮箱；启用/重新生成后用一次性卡片展示恢复码并提示离线保存。
   - **HNSW 压测与性能实测文档（M2-07）**：`internal/search/bench/hnsw_bench_test.go`（build tag `hnswbench`）在**真实库**上用 10 条真实检索词做向量检索，对 `hnsw.ef_search` ∈ {40,100,200} 各重复 20 次统计 P50/P95/P99，并用「关闭索引扫描」的暴力精确检索做延迟与召回对照。结果与结论写进 **`docs/perf/hnsw-benchmark.md`**：ef=40 时 P95 13ms、ef=100 时 P95 16.6ms，暴力精确检索 8.5–16.5 秒（差约三个数量级）；ef=40 的 recall@50 只有 0.607，ef=100 为 0.750、recall@10 为 1.000。
   - **语义召回显式提高 `hnsw.ef_search` 到 100**：默认的 40 会漏掉一批真邻居（recall@50 仅 0.607），而语义召回的职责就是「补充召回」。检索侧在语义查询事务里 `SET LOCAL hnsw.ef_search = 100`，P95 只从 13ms 升到 16.6ms，仍远低于 M2 的 800ms 验收线。
   - **全量向量回填已完成**：真实库 68 万条漏洞**全部向量化完成**（680,436 条，`embedding_jobs` 无 pending、无 failed），耗时 5 小时 18 分、平均约 24 条/秒。实测规模：HNSW 索引 **5.15 GB**、向量列 **2.60 GB**（部署文档的磁盘预算已按实测更新）。
   - **浏览器兼容性实测（M1.5-09）**：在独立容器（`pgvector/pgvector:pg16`）上把初始化、登录、绑定 TOTP、恢复码一次性展示、动态口令登录、恢复码登录与重复使用、改密二次因子、账号锁定与破窗重置、以及全部管理页渲染逐项跑通，结论与复现步骤写进 **`docs/browser-compat.md`**。实测同时发现并修复了两个真实缺陷：点账号菜单整页崩溃（Base UI 的 `Menu.GroupLabel` 缺 Group 上下文）、审计列表编号恒为 0（视图转换漏拷主键）。
2. 修复了什么问题
   - **修复关键字过滤把绝大多数结果误杀的问题（R15）**：原口径 `similarity((title||' '||description), 关键字) > 0.15` 要求「整段文本」与关键字的相似度超过 0.15，实际几乎不成立——真库实测 `product='nginx'` 的 491 条漏洞加上关键字后**只剩 4 条**。改为「标题或描述包含关键字」（ILIKE 子串包含；多个词需全部出现、大小写不敏感；`%`/`_` 按字面量匹配）。同时该谓词能命中 `idx_vuln_text_trgm`（Bitmap Index Scan），真库实测 keyword='nginx' 约 **22ms**，原先是走不了索引的**全表扫描 25 秒**。检索与合规导出两条路径共用同一套口径。
   - **修复超长漏洞描述导致向量回填整批失败的问题**：真实数据里存在上万字符的 PoC 描述（最长 6.4 万字符），向量服务对超长输入直接返回 400，全量回填因此留下 3 条永久失败记录。Embedding 客户端现在把每条输入截断到 8000 字符（按字符而非字节，中文不会被砍坏），失败记录已全部补回成功。
   - 修复 MCP 工具入参 `enable_semantic` / `enable_rerank` 解析后即被丢弃、两个增强开关形同虚设的问题。
   - 修复 MCP `_meta` 的增强状态被硬编码成 `none`、调用方永远看不到真实降级原因的问题。
   - 修复工具调用审计只记动作名、查不到耗时的问题。
   - 修复同步状态列表只取 `sync_state`、导致「跑过同步但状态行缺失」的来源在运维页上完全不可见、也无法手动触发同步的问题（现在取 `sync_state` ∪ `sync_runs` ∪ 配置来源的并集）。
   - **修复向量回填把「上游短暂抖动」当成「永久失败」的问题**：全量回填实测中向量服务偶发返回 503（upstream connection failed），旧口径下失败任务立即回到待办，下一轮又被捞出，三次重试在几秒内耗尽 → **整批 32 条记录被判成 failed**（一次抖动报废一批数据）。现在失败任务带退避时间，不会立刻重试；`--retry-failed` 可把已判失败的记录捞回来重排。
   - **修复失败任务重排后仍被判死的问题**：重排与全量入队现在会把 `attempts` 清零（此前只改状态，重试次数已用尽的记录会被立刻再次判死，永远出不了队列）。

   - 导出行的可空字段（描述、等级、CWE、参考链接等）在 SQL 侧统一 `coalesce` 成空串，扫描不再因 NULL 中断整批导出。
   - 修复源码里几处注释出现乱码字符（U+FFFD 替换字符）的问题：`cmd/diting/serve.go`、`internal/api/handlers_audit.go`、`docs/superpowers/plans/2026-12-05-diting-single-user-settings.md` 与 `.superpowers/sdd/2026-12-04-diting-m1-backend/progress.md`。
   - **修复点右上角账号菜单整页崩溃的问题**：`DropdownMenuLabel` 用的是 Base UI 的 `Menu.GroupLabel`，必须挂在 `Menu.Group` 里才有上下文，否则 Base UI 抛 `MenuGroupContext is missing`（生产构建被压缩成错误码 31，落进 Next 全局错误边界 → 整页变成「This page couldn't load」）。现已在 `web/components/app-shell.tsx` 用 `DropdownMenuGroup` 包住标签。
   - **修复审计日志列表编号恒为 0 的问题**：视图转换 `newAuditLogView` 漏拷 `entry.ID`，查询层取到的主键在转视图时被丢掉，导致 `/admin/audit` 的「编号」列全是 0。现已补上并加了回归断言。
3. 修改或优化了那些东西
   - **新增 CI 流水线（M0-05）**：`.github/workflows/ci.yml` 两条主线——后端（gofmt + go vet + 全量单元测试 + 构建）与前端（Radix 依赖检查 + ESLint + 类型检查 + 静态导出构建）。测试用 `pgvector/pgvector:pg16` 服务容器：绝大多数测试要在真实库里跑真实迁移与真实 SQL，缺数据库的 CI 等于什么都没检查；迁移 0007 起还需要 vector 扩展，扩展装在 public，与测试连接的 search_path 一致。
   - `internal/api` 的 `Deps` 增 `Search` 字段：serve 装配时注入带向量客户端的检索服务，REST 与 MCP 共用同一个实例；未注入时退回按连接池构造的纯工程检索（测试与旧路径行为不变）。
   - `internal/search/http.go` 增 `enable_semantic` 查询参数，REST 与 MCP 的入参语义保持一致。
   - 版本号升到 0.4.0（`cmd/diting/serve.go` 的 `appVersion` 与 MCP 兜底版本同步）。
   - README 更新能力概览、命令表与目录说明；新增迁移已应用到远程库 `public`（`diting migrate --allow-remote` 应用 1 个迁移）。
   - README 新增「运维与审计」小节，列出运维与审计接口及其语义。
   - 实测：真实库 68 万条漏洞、`bge-m3`（1024 维），小批量回填 8 条约 3 秒、失败 0；`vector_dims(embedding)` = 1024，任务状态正确转为 `done`。全量回填按 ≥20 条/秒目标线折算约 9.5 小时起步，需另行执行。
   - **回填吞吐实测**：500 条 / 6 秒 ≈ **92.8 条/秒**，远超 D19 的 ≥20 条/秒目标线；回填期间向量服务有 503 抖动，退避与重排机制因此补上。
   - `internal/settings` 增设置目录（`catalog.go`）：15 个设置项的 key、名称、分组、类型、说明与只读标记集中一处，前后端共用同一份口径，后端拒绝目录外的 key。
   - **PRD 与实现对齐**：`docs/DiTing-PRD.md` 按当前实现回填——§2.3/§2.4 把 MCP 端的「短期 JWT Bearer Token」改成实际口径「静态 Bearer Token（库中只存 SHA-256 摘要，管理端可吊销）」；§3 技术栈表把 Passkey / JWT / colly / pquerna-otp 四项标注为「未引入」并写明各自原因（TOTP 已自实现、AVD 用 net/http + 正则、Passkey 尚未实现）；AVD 字段口径按站点实际渲染修正（原写「漏洞类型」，实为 CWE）；§9 验收核对表重排为「条目 + 勾选框」一一对应，38 项里勾选 34 项（未勾选的 4 项全是 Passkey），并补上恢复码「明文只展示一次」、Bearer Token 口径调整、检索 P95 实测 263ms 三条备注；新增**附录 B「与实现的偏差对照」**，逐条记下原设计、当前实现、理由与影响面。

### v0.3.1  2026-12-05

修复结构化检索的延迟：真实数据量下 P95 从 7.58 秒降到 263 毫秒，满足 PRD「纯工程模糊匹配 P95 ≤500ms」的验收线。

1. 添加了什么功能
   - **检索覆盖索引迁移 `0006_search_covering_indexes`**：`affected_products (product, vendor, vulnerability_id)` 与 `vulnerabilities (id) INCLUDE (cvss_v3_score, published_at, primary_id, status)`。前者让「候选产品 → 命中漏洞集合」这一步走 Index Only Scan，后者让「命中集合 → 按 cvss 排序取前 N」走 Index Only Scan。**两个索引缺一不可**（实测：只有前者 P95=468ms，只有后者 P95=750ms，缺两个 P95=833ms）。对应升级脚本 `docs/db/2026-12-05-v0.3.1-search-covering-indexes.sql`。
   - **真实数据检索延迟基准**：`internal/search/live_latency_test.go`（`-tags live`），从库里取 40 个高频产品做样本，逐个查询并断言 P95 ≤500ms。

2. 修复了什么问题
   - 修复检索延迟远超 PRD 验收线的问题：真实库（vulnerabilities 65.7 万行 / affected_products 118 万行）下 40 个高频产品样本实测 **P50=6.79s P95=7.58s MAX=7.64s**，远超 500ms。改造后 **P50=37ms P95=263ms**。根因有四处：
     - **trigram 谓词不命中 GIN 索引**：`similarity(alias_norm, $1) > 0.3` 这种写法 pg_trgm 的 GIN 索引不支持，每次都退化成全表扫描。改用 `%` 运算符（语义与 `similarity() >` 等价，已实测命中集完全一致），并用 `SET LOCAL pg_trgm.similarity_threshold` 把阈值对齐到代码常量。
     - **漏洞 ID 过滤把 uuid 转成了文本**：`v.id::text = ANY($1::text[])` 在 2.3 万个 ID 时要 65 秒（文本比较无法用主键索引）；改成 uuid 比较后降到 231 毫秒。
     - **受影响产品的几十万行被整批拉回应用层**：原实现把候选产品下的所有受影响产品行读进 Go 再做版本判定。改为按「版本元组」去重后判定（精确版本行与区间版本行分开处理），判定结果按同一个元组键带回 SQL 完成筛选——版本判定仍然只走 `version.Match`，没有另写一套字符串比较。
     - **结果集把宽列一起取回**：为 20 条结果回表几万行漏洞记录。改为两段式取数——主查询只取排序需要的窄列，再按主键把当前页几十行的宽列（标题/等级/描述）回表补齐。

3. 修改或优化了那些东西
   - `internal/version` 新增导出函数 `Parseable(v string) bool`，口径与 `Match` 内部完全一致；查询版本为空或不可解析时可直接跳过整套版本过滤（此时 `Match` 对任何受影响产品都返回「未知」，不过滤也不误过滤）。
   - `internal/search` 的 `Get` 改为按 uuid 比较主键，不再用 `id::text` 全表扫。
   - 关键字（keyword-only）检索的 `similarity(...) >` 谓词保持原语义未改（PRD 第 295 行的 500ms 验收线只针对 `software_name + version` 路径）；这条路径仍是慢路径，已在设计文档 §15.2 记为 R15 待办。
   - 设计文档 §11 补上结构化检索的实现口径与实测数据，§15.2 补 R15（检索延迟依赖这两个覆盖索引，后续改表结构必须同步迁移 0006）。

### v0.3.0  2026-12-05

补齐 M1 的前端部分：谛听现在有可用的 Web 界面（登录、漏洞检索、用户管理、个人中心改密），前端以静态产物内嵌进 Go 二进制，部署仍然只有一个可执行文件。

1. 添加了什么功能
   - **前端脚手架**：`web/` 下从零搭起 Next.js 16（App Router）+ Tailwind v4 + shadcn/ui（Base UI 预设，`@base-ui/react`，不引入任何 Radix 包），`output: 'export'` 纯静态导出，产物由 Go 的 `embed.FS` 打包进二进制。
   - **静态托管**（设计文档 §5）：新增 `internal/web` 包，把前端产物挂到 `/*`；目录式路由命中各自的 `index.html`，`/_next/static/**` 长缓存、HTML 入口不缓存，未命中路径回落到 `404.html`；`/api/**` 与 `/mcp` 前缀的未命中路径仍返回 JSON 错误体。前端没构建时服务照常启动，根路径给出构建提示页。
   - **登录页**：密码登录已接 `POST /api/v1/auth/login`，`must_change_password` 的账号会被引导去改密；OTP / Passkey / 恢复码三种方式先给出版面骨架，等后端接口就绪后接入。
   - **检索页**：软件名 / 版本 / 关键词 / 排序 / 每页条数 / 含已撤回记录的查询面板，结果表格展示编号、标题、等级、状态、版本匹配、CVSS 与发布时间，点行看详情，支持分页；`degraded` 时给出降级横幅，`enhancement_status` 以徽标呈现。
   - **用户管理页**：用户列表、创建、编辑、启用/停用、重置密码（临时密码只显示一次，可复制）。
   - **个人中心**：账号信息与自助改密（`POST /api/v1/profile/password`）；OTP 二维码、Passkey 管理、恢复码重新生成为占位。
   - **工程配套**：`web/scripts/check-no-radix.mjs` 扫描依赖与锁文件里的 `@radix-ui/*`（`pnpm check` 与 `make web-check` 都会跑）；`make web-install / web-build / web-dev / web-check` 四个前端目标；新增 `docs/web-frontend.md` 说明技术栈、目录、命令、接口对应关系与未就绪清单。

2. 修复了什么问题
   - 修复前端构建期 Tailwind 指令未生效的问题：Next 16 需要在 `next.config.ts` 里配置 Turbopack 的 `@tailwindcss/turbopack` loader，缺了它 `@theme` / `@apply` 会被当成未知规则，构建出来的页面没有样式。
   - 修复 `tw-animate-css` 无法被 Turbopack 解析的问题：该包只声明了 `style` 条件，裸包名导入报 `Module not found`，改为直指包内文件路径。
   - 修复登录页被 TypeScript 拒绝的问题：App Router 的页面文件只能默认导出，命名导出会报 `TS2344: Type 'typeof import(".../app/login/page")' does not satisfy the constraint 'AppPageConfig<"/login">'`。

3. 修改或优化了那些东西
   - 前端字体改用系统字体栈（含 PingFang SC / 微软雅黑 / Noto Sans CJK SC），不再依赖构建期联网拉取 Google 字体。
   - 未命中的接口路径统一返回与其它接口一致的 `{"error":{"code","message"}}` 错误体，避免浏览器拿到 HTML 误判接口故障。
   - 静态响应补上 `X-Content-Type-Options`、`Referrer-Policy`、`X-Frame-Options` 与区分产物/入口的缓存策略。
   - 服务版本号统一升到 0.3.0（`cmd/diting/serve.go` 的 `appVersion` 与 MCP 兜底版本）。

### v0.2.0  2026-12-05

在 M1 后端底座（v0.1.0）之上补齐 OSV 增量同步链路：修复窗口续传与生态跳过两个导致数据不完整的缺陷，新增一次性手动触发同步的命令，并按实测把 OSV 的口径与限制写进文档。

1. 添加了什么功能
   - **手动触发同步命令**：`diting sync [--source <来源>] [--ecosystems <列表>] [--allow-remote]`。与定时调度共用同一套适配器工厂、同一份游标与同一把会话级 advisory lock；来源可用 `--source` 指定（cvelistv5 / nvd / osv），OSV 的生态可用 `--ecosystems` 临时覆盖（如 `--ecosystems npm,pypi`）。
   - **适配器部分失败上报通道**：新增游标 Extra 键 `etl.ExtraKeyErrors`（`internal/etl/adapter.go`）。适配器可以在"部分数据没拿到、其余照常完成"时把原因写进游标，管线据此把本次同步标记为 `failed` 并把原因并入 `sync_runs.error` 与 `sync_state.last_error`。
   - **OSV 生态级容错**：某个生态包抓取失败（404、网络错误等）时，OSV 适配器把该生态记入游标的 `failed_ecos`、把原因写进 `errors`，然后继续处理后面的生态；单条 advisory 解析失败记入 `failed_ids` 并跳过。任一生态缺失都不会再被静默吞掉。

2. 修复了什么问题
   - 修复 OSV 窗口续传重复读取同一条 advisory 的问题：窗口读取的起始序号与"已消费计数"原本初始化成同一个值，导致起点处的第一条永远跳不过去，每个窗口都在重读前几千条相同记录（实测 npm 抓取计数一路涨到 8.5 万，库里却只有 5000 条不同记录，后 5 万条全在覆盖前 5000 条）。改用独立的"已扫描条数"计数器后，entry 序号正确推进。
   - 修复 OSV 某个生态可能被永久跳过的问题：续传用的 ETag 与"已完整入库快照"的 ETag 原本共用一个游标键，生态半途中断后下一轮拿未跑完的 ETag 做条件请求，包没变时服务端回 304，该生态剩余数据再也补不齐且没有任何报错（典型表现是"npm 只有前 11 万条，后 12 万条永远不来"）。现在拆成两个键：`osv_etag:<生态>` 只用于续传时判断包体是否变化，`osv_done:<生态>` 只在生态完整入库后写入、也是唯一允许发起条件请求的依据。
   - 修复 `affected_products` 唯一键不含 ecosystem 导致跨生态同名产品互相覆盖的问题：OSV 的一条 advisory 可能同时影响多个生态下的同名产品（实测 GHSA-464c-974j-9xm6 同时含 npm 与 PyPI 的 aws-cdk-lib，版本区间还相同），原唯一键会让后写入的一行覆盖先写入的一行、丢掉生态归属。新增迁移 `0005_affected_products_ecosystem` 把 ecosystem 纳入唯一键，并把 ecosystem 与 vendor 一并改为 NOT NULL 空串（Postgres 视 NULL 互不相等，写 NULL 会让唯一约束静默失效）。
   - 修复 ETL 部分失败被记成成功的问题：管线原本无条件把同步结果登记为 `status='ok'`，现在适配器上报了部分失败就记 `failed`。
   - 修复 OSV 规范 ID 选取漏掉发行版上游通道的问题：Alpine 这类发行版 advisory 的自身编号（ALPINE-CVE-2006-20001）不是 CVE，规范 ID 现在按"aliases 里的 CVE → upstream 里的 CVE → 自身编号"三级选取，没有 upstream 通道就会与 cvelistV5 的同一条漏洞对不上。
   - 修复 OSV 生态名未归一的问题：配置侧统一小写并去掉 `:vX.Y` 版本后缀（`Alpine:v3.14` → `alpine`、`Debian:13` → `debian`、`PyPI` → `pypi`），否则 `PyPI` 与 `pypi` 会算成两个生态、同一份数据落成两行。

3. 修改或优化了那些东西
   - OSV 适配器改为"轮次 + 窗口"两层模型：一轮走完全部生态，每个生态内部按 entry 序号切窗口（默认每窗 5000 条），一轮 Fetch 只交付一个窗口；单个生态处理完立刻释放它的包体（六个生态的包合计约 386 MB，不必同时留在内存里）。
   - OSV 适配器支持按生态分别记录 ETag，一个生态的包没变不影响其它生态。
   - 内存合并层的受影响产品去重键与数据库唯一键口径对齐（`source|vendor|ecosystem|product|version_range_raw` 五段），并补上"不同生态的同名产品必须保留两条"的回归测试。
   - 文档 `docs/etl/osv.md` 补齐：生态包实测体积、桶目录名首字母大写的坑、生态名归一规则、upstream 别名通道、窗口模型与游标键表、双 ETag 的必要性、以及"OSV 没有增量包"的实测结论（`modified.zip` / `modified.json` / `all.json` 全部 404，OSV API 的 `/v1/vulns/modified` 也不支持），当前只有"全量快照包 + ETag 短路"这一条增量路径。
   - 手动触发与定时同步共用同一入口，运维不再需要为了跑一次同步去改配置或重启服务。
   - 修订 PRD 第 21 行与设计文档数据源机制表里"OSV GCS 增量包"的表述：官方桶不提供增量包，增量机制统一表述为"全量快照包 + ETag 条件请求短路"。
   - 记录全量实测结论：OSV 六生态全量 369626 条 / 94 分 27 秒（≈65 条/秒）/ 失败 0，`affected_products` 595578 行，三表合计 2103 MB（对照 D12 的 5–15 GB 预算，在范围内）；第二轮同步 2.26 秒、0 条（全 304 短路）。

### v0.1.0  2026-12-04

谛听（DiTing）M1 后端底座首个版本：完成数据底座、检索、认证基础、MCP 服务与运维接口，前端待后续版本。

1. 添加了什么功能
   - **多源 ETL**：cvelistV5、NVD API 2.0、OSV 三个来源的增量适配器；统一增量游标与增量水位线；按窗口拉取并逐窗口持久化游标，中断只丢一个窗口。
   - **CNNVD 手工导入通道**：解析官方 XML 包，提供 `diting import cnnvd <文件或目录>` 命令；官方站点有签名校验与反爬，自动抓取默认关闭。
   - **产品别名**：内置 20 条别名种子（`diting seed aliases`），检索时用别名 + trigram 相似度扩展候选产品。
   - **漏洞检索服务**：按软件名 / 版本 / 关键词检索；按版本区间语义判定受影响情况（精确命中、区间命中、无法判定保留、不匹配过滤）；支持 CVSS、发布时间、类型四种排序与分页。
   - **认证基础**：Argon2id 密码哈希、服务端会话、登录限流与账号锁定、首个管理员引导创建、用户管理接口、审计日志写入。
   - **MCP 服务**：自研 Streamable HTTP MCP（2026-07-28 规范），提供 `server/discover`、`tools/list`、`tools/call`；工具 `search_vulnerabilities` 与 `get_vulnerability`；静态 Bearer Token 认证，令牌在数据库中管理。
   - **旧版 MCP 客户端兼容层**：官方 SDK（MCP Inspector、Claude Desktop）仍停在 `2025-11-25`，`/mcp` 增加 `initialize` 握手 + `Mcp-Session-Id` 会话的兼容路径，使这些客户端可直连；2026-07-28 严格路径不受影响（漏带头仍报 `-32020`，未知版本仍报 `-32022`）。
   - **系统设置**：Embedding / Rerank 地址、令牌、维度与超时等运行时可调项；敏感项 AES-GCM 加密存储且只回显是否已配置；支持 HTTP / SOCKS5 代理的客户端工厂。
   - **命令行**：服务启动（REST + MCP 同端口）、数据库迁移、全量归档导入、手工导入、别名种子、打印初始化令牌、本机破窗重置密码。
   - **MCP 令牌管理命令**：`diting mcp-token create --name <名称> [--user <用户名>]`（明文只显示一次，库里只存 SHA-256 摘要与前缀）与 `diting mcp-token list`；M1 阶段没有管理界面，这是拿到可用令牌的唯一入口。
   - **ETL 调度器**：进程内按运行时设置的间隔（`etl.sync_interval`）与随机抖动错峰执行同步，每轮按当前设置重建适配器（User-Agent、代理改动下个周期生效）；用 PostgreSQL advisory lock 保证同一来源同一时刻只有一个同步在跑，多实例或手工触发重叠时本轮直接跳过。
   - **自助改密**：`POST /api/v1/profile/password`（改密后清除「必须改密」标志并撤销其它会话）。
   - **管理员重置他人密码**：`POST /api/v1/users/{id}/reset-password` 返回一次性临时密码，仅此一次可见。
   - **REST 检索接口**：`POST /api/v1/vulnerabilities/search`，与 MCP 工具共用同一套检索服务。

2. 修复了什么问题
   - 修复 ETL 写入路径与查询路径 ID 归一口径不对称导致记录整条丢失的问题。
   - 修复跨源引用同一漏洞时无法合并（GHSA / OSV / AVD 编号被误大写）的问题。
   - 修复 cvelistV5 适配器把变更清单当待办队列、稳态每轮重复下载全部条目的问题。
   - 修复版本精确匹配用字符串全等导致的误过滤（`1.2` 与 `1.2.0` 被判为不同版本）。
   - 修复 ETL 失败时用已取消的上下文写库，导致同步状态永远停在 `running` 的问题。
   - 修复 `diting migrate` 可能误连远程数据库的隐患（现在默认拒绝非本机目标）。
   - 修复 IP 限流只按小时计数、命中后永久拒绝的问题（现在按最近一次失败时间起算 15 分钟冷却）。
   - 修复禁用用户时只撤销会话、未吊销其 MCP 令牌的问题。
   - 修复审计动作同一语义出现两套拼写（点号与下划线混用）的问题。
   - 修复 MCP `structuredContent` 字段名与工具声明的 `outputSchema` 不一致的问题（此前输出的是 Go 字段名 `Items`/`PrimaryID`，而 schema 声明的是 `items`/`primary_id`）。
   - 修复 MCP 传输层未按 2026-07-28 规范强制校验必填项的问题：每个 POST 都必须带 `MCP-Protocol-Version` 头并与 body 一致（缺失或不等一律 400 + `-32020`，`-32022` 只留给"版本本身不受支持"），`_meta.clientCapabilities` 缺失或不是对象时要按 400 + `-32602` 拒绝。
   - 修复 CNNVD XML 导入把关联 CVE 当作源内 ID 的问题（两条不同 CNNVD 编号、同一 CVE 的记录会撞唯一键相互覆盖；现在缺自身编号的条目直接跳过并计入失败数）。
   - 修复 CNNVD 导入在整包解析失败时不在 `sync_runs` 留痕的问题（运行记录此前根本不会创建，或创建后永远停在 `running`）。
   - 修复 `diting serve` 只有桩实现、服务实际上无法启动的问题（HTTP 服务、路由与 MCP 端点、ETL 调度器与数据库迁移现在全部接在 `serve` 里）。
   - 修复 `diting seed aliases` 只存在于 README、命令行里没有该分支的问题（别名种子此前无法写入）。
   - 修复 `diting setup-token` 与 `diting admin reset-password` 两条命令未接入命令行分发的问题（实现与测试都在，但二进制里调用只会报"未知子命令"，README 承诺的破窗手段实际不可用）。
   - 修复 cvelistV5 受影响产品在 CVE 只给 `packageName`、不给 `product` 时（Red Hat 等 CNA 的常见写法）解析出空产品名的问题：现在用 `packageName` 兜底，两者都缺失时不出行，避免落库后产生检索不到的空产品行。
   - 修复初始化令牌闭环断裂的问题：`diting setup-token` 把令牌写进 `system_settings`，而 `/api/v1/setup` 只认环境变量 `SETUP_TOKEN`；README 承诺的"留空则首启随机生成并打印到日志"也从未实现。现在 `serve` 首启（库里没有用户）且未配置环境变量时自动生成令牌、加密入库存并打印一次，`/api/v1/setup` 同时接受库内令牌（环境变量仍优先）。

3. 修改或优化了那些东西
   - 统一了 severity / status / primary_id 的归一规则（大小写不敏感 + 编号前缀归一）。
   - 版本区间判定改为按 `exact / range / unknown / none` 四类语义分派，检索层按语义过滤而非字符串比较。
   - 检索性能实测 P95 约 38ms（1000 条漏洞、200 次查询），远低于 500ms 的目标。
   - 数据库结构迁移改为应用内嵌执行，配套 `docs/db/` 下的人工升级脚本，并加结构漂移比对测试防止两边走样。
   - 增加端到端冒烟测试：建库迁移 → ETL 灌入样例 → 管理员登录 → REST 检索 → MCP 工具调用一条链路走通。
   - 用官方 MCP Inspector 2.17（CLI 模式）实测通过 `tools/list` 与 `tools/call`，设计文档里程碑 M1-19 由此闭环；配套脚本 `.smoke/inspector.sh`。
   - 新增真实上游冒烟用例（`-tags live`，默认不编译）：cvelistV5 / NVD / OSV 三个适配器直连上游验证响应形状，另有一条用真实 cvelistV5 数据跑完整落库路径；本轮据此发现并修复了 `packageName` 兜底缺陷。
   - CNNVD XML 解析改为流式：识别到记录元素只解码这一棵子树，内存占用不再随 XML 包体积增长。
   - CNNVD 目录导入改为单个包失败不中断整批，全部处理完后汇总失败清单并以非 0 退出码结束。
   - 手工导入开关独立为 `ETL_IMPORT_ENABLED`，与定时抓取开关解耦（关掉自动同步不影响管理员的一次性导入）。
   - 项目更名为「谛听（DiTing）」，模块路径、配置项、User-Agent 等同步调整。
