# 变更日志

### v0.4.0  2026-12-05

把谛听从「多用户」改成「单用户」：系统里只有一个身份，没有用户表、没有账号列表、登录也不用填用户名；账号状态（密码、锁定、OTP、Passkey、恢复码）统一放进 `system_settings` 这张通用 KV 表里，表的元数据由代码里的目录（catalog）提供，前端按元数据自动渲染设置页。

1. 添加了什么功能
   - **通用 KV 存储表**：沿用并扩展 `system_settings`（新增 `name`/`value_type`/`default_value`/`description`/`group_name`/`is_secret`/`is_readonly`/`sort_order` 七列与 `idx_system_settings_group` 索引），值列保持 JSONB，未设置用 JSON null 表示；敏感项沿用现有 `{"enc":true,"data":"<base64>"}` 信封加解密格式，密钥沿用 `OTP_ENCRYPTION_KEY`。
   - **元数据目录**：新增 `internal/settings/catalog.go`，登记全部 29 个键（auth / embedding / rerank / ai / etl 五组）的名称、说明、类型、只读标记与排序；服务启动时 `settings.EnsureCatalog` 把目录同步进表里，作为键位元数据的唯一来源。
   - **类型化读写**：新增 `GetString`/`GetBool`/`GetInt`/`GetJSON`/`Items`/`Delete`；值为 JSON null 的敏感项不会被误当成密文解密（不会出现「密文长度不合法」）。
   - **系统初始化页**（`web/app/setup/page.tsx`）：首次启动用初始化令牌设定显示名（默认 **DiTing**）与密码；已初始化的系统再访问会提示「系统已初始化」。
   - **只读设置接口与设置页**：`GET /api/v1/settings` 返回按分组的键位元数据（字段全 snake_case，敏感项只给 `configured`/`hint`），前端 `/admin/settings` 按元数据自动渲染（字符串/数字/布尔/JSON 各对应一种控件，敏感项只显示输入框与提示，只读项禁用并说明来源）。
   - **数据库迁移**：`0007_single_user_settings`（扩容 `system_settings` + 把 `users`/`user_passkeys`/`user_recovery_codes` 的数据搬进 `auth.*` 键 + 审计表加 `username` 列）、`0008_drop_users`（删除三张用户表并摘除用户外键约束），并提供对应的 `docs/db` 升级脚本与回滚脚本。

2. 修复了什么问题
   - 修复登录接口把「用户不存在」与「密码错误」区别对待的问题：单用户模式下登录只回 `invalid_credentials`，不再泄露账号是否存在。
   - 修复审计日志依赖 `audit_logs.user_id` 外键导致无法在无用户表结构下写入的问题：改为写 `username`（系统触发写 `system`），并加 `idx_audit_logs_username_time` 索引。
   - 修复迁移脚本被 DBA 手工执行后再跑 `diting migrate` 会失败的问题：`0007` 里的改列语句与 `0008` 里的删表语句都改成先探测对象是否存在再执行。

3. 修改或优化了那些东西
   - **账号与会话**：删除 `users`、`user_passkeys`、`user_recovery_codes` 三张表以及 `/api/v1/users` 路由组、`requireAdmin` 中间件与前端用户管理页；会话不再携带用户 id；账号锁定与登录失败计数改读写 `auth.failed_login_attempts` / `auth.locked_until`（RFC3339 UTC），IP 维度限流逻辑不变。
   - **登录与初始化接口**：`POST /api/v1/auth/login` 只收 `{password}`；`POST /api/v1/setup` 收 `{password,display_name,bootstrap_token}`；`GET /api/v1/auth/me` 返回 `username`/`display_name`/`must_change_password`/`otp_enabled`/`passkey_count`/`last_login_at`/`created_at`；二次因子四个接口（OTP / Passkey / 恢复码）已就位但返回 501 `not_implemented`，密钥与凭证的存储位已预留。
   - **命令行**：`diting admin reset-password` 不再接受用户名参数（重置系统唯一用户并撤销其会话）；`diting mcp-token create` 去掉 `--user` 参数；`diting setup-token` 的判据改为「系统是否已初始化」。
   - **前端**：登录页去掉用户名输入框；新增初始化页；个人中心去掉邮箱与角色徽章；导航去掉用户管理入口；`SessionUser` 类型随之调整。
   - 文档同步更新 README、PRD（2.3 认证与账号体系、5 数据库表结构）、前端说明文档与本次设计文档。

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
