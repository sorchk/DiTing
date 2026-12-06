# 浏览器兼容性实测（M1.5-09）

本文件记录多因子认证（M1.5-01/05/06/07）与各管理页在真实浏览器里的实测结论。
实测时间：2026-12-06；实测对象：v0.4.0（`feat/m1-backend` 分支，提交 85f20d0 及后续修复）。

## 1. 实测环境

| 项 | 值 |
| --- | --- |
| 浏览器 | Chrome（DSH ego-lite 自动化浏览器，1280×813 视口） |
| 前端 | Next.js 静态导出产物（`make web-build` → `internal/web/dist` → `go:embed` 进二进制） |
| 后端 | `diting serve`，监听 `127.0.0.1:9199` |
| 数据库 | 独立 Docker 容器 `pgvector/pgvector:pg16`（映射 55432），跑满 0001–0008 迁移 |
| 向量服务 | 未配置（语义检索按预期降级为纯工程检索） |

**为什么不连生产库**：生产库当时已被手工改成单用户结构，与本分支的多用户代码不兼容（`relation "users" does not exist`），
实测改用独立容器，避免污染真实数据。

## 2. 结论一览

| 流程 | 结果 | 说明 |
| --- | --- | --- |
| 首次初始化 `/setup` | 通过 | 需同时带 `X-DiTing-Request: 1` 与 `Origin`，令牌头名是 `X-Setup-Token` |
| 用户名 + 密码登录 | 通过 | 落库审计 `auth.login`（stage=password） |
| 个人中心渲染 | 通过 | 账号信息 / 个人资料 / 安全设置（改密、OTP、恢复码）三个页签 |
| 绑定 TOTP | 通过 | 二维码图 + 密钥明文展示，确认后生效 |
| 恢复码一次性展示 | 通过 | 生成 8 组，明文只在生成后展示一次 |
| 动态口令登录 | 通过 | 密码通过后自动切到「二次验证」卡片，校验通过即建会话 |
| 恢复码登录 | 通过 | 登录后该码立即标记已用（库里 1 已用 / 7 未用） |
| 恢复码重复使用 | 正确拒绝 | 接口返回 `invalid_second_factor`「恢复码不正确或已被使用」，前端弹 toast 提示 |
| 退出登录 | 通过 | 账号菜单 → 退出登录 → 回登录页 |
| 账号菜单展开 | **发现缺陷并修复** | 原实现点菜单整页崩成 Next 错误页，见 3.1 |
| 改密码（已启用 OTP） | 通过 | 缺口令前端提示「请输入 6 位动态口令」；口令错误后端返回「第二因子验证不正确」；口令正确则「密码已更新」，旧密码随即失效 |
| 账号锁定 | 通过 | 连续输错达到 5 次后锁定 15 分钟，**锁定期间用正确密码同样被拒**（`account_locked`） |
| 破窗重置 | 通过 | `diting admin reset-password admin` 清除锁定、失败计数归零、撤销全部会话与未消费的 challenge |
| 各管理页渲染 | 通过 | `/search`、`/profile`、`/admin/users`、`/admin/tokens`、`/admin/settings`、`/admin/audit`、`/admin/etl` 均正常渲染，无错误页（`/admin/export` 已在 v0.8.0 随合规导出功能下线移除） |
| 审计编号列 | **发现缺陷并修复** | 原实现所有记录编号恒为 0，见 3.2 |

## 3. 本轮发现并修复的缺陷

### 3.1 点账号菜单整页崩溃

**现象**：点击右上角账号菜单，页面直接变成 Next.js 错误页「This page couldn't load」；刷新后正常，再点必崩（开发模式与生产构建均复现）。

**根因**：`web/components/ui/dropdown-menu.tsx` 的 `DropdownMenuLabel` 用的是 Base UI 的 `Menu.GroupLabel`，
而 `web/components/app-shell.tsx` 直接把它放在 `DropdownMenuContent` 下、**外面没有 `<DropdownMenuGroup>`**。
Base UI 的 `useMenuGroupRootContext()` 在找不到 Group 上下文时抛
`Base UI: MenuGroupContext is missing. Menu group parts must be used within <Menu.Group> or <Menu.RadioGroup>.`
（生产构建被压缩成错误码 31，落进 Next 全局错误边界，于是整页变成错误页）。

**修复**：`app-shell.tsx` 用 `DropdownMenuGroup` 包住 `DropdownMenuLabel`，并注释说明原因。
修复后菜单正常展开（`role="menu"`，含「漏洞检索 / 个人中心 / 退出登录」），退出登录也正常跳转。

### 3.2 审计日志编号恒为 0

**现象**：`/admin/audit` 表格「编号」列每行都是 0。

**根因**：`internal/api/handlers_audit.go` 的 `newAuditLogView` 没有把 `entry.ID` 拷进视图，
而视图字段 `ID int64` 的零值是 0——查询层其实取到了主键，是转换时丢的。

**修复**：视图转换补上 `ID: entry.ID`，并在 `internal/api/handlers_ops_test.go` 的
`TestListAuditLogsReturnsEntries` 里加了「每条记录 ID 必须大于 0」的断言，防止再犯。

## 4. 已知限制

- **会话被吊销后，已打开的标签页不会立刻跳登录页**：`Protected` 外壳只在挂载时拉一次 `/auth/me`，
  之后若会话在别处被吊销（例如 CLI 重置密码），页面会保留旧的用户信息，直到刷新为止；
  期间接口调用都会返回 401。刷新即回到登录页，行为可接受。
- **Passkey 尚未做浏览器实测**：v0.6.1 起 Passkey 全链路（注册 / 第二因子登录 / 免密登录 / 删除）已实现，
  但本轮没有可用的真实认证器（自动化浏览器没有绑定的平台认证器），因此只做了协议层与路由层的
  单元测试，**注册与断言的端到端流程仍需人工用带指纹 / PIN 的设备实测**。实测重点：
  RP ID 与访问域名是否一致（用 IP 访问时入口会隐藏）、`allowCredentials` 留空的免密模式能否挑到凭据、
  删除时密码 + 断言的双重确认是否顺畅。
- **检索结果为空属预期**：实测库是空库，只有迁移没有漏洞数据，检索页返回「共 0 条结果」是正常的；
  真实数据下的检索与语义召回性能见 `docs/perf/hnsw-benchmark.md`。

## 5. 复现步骤（最小集）

```bash
# 1. 起一个隔离库
docker run -d --name diting-mfa-test -e POSTGRES_USER=diting -e POSTGRES_PASSWORD=diting \
  -e POSTGRES_DB=diting -p 55432:5432 pgvector/pgvector:pg16
docker exec diting-mfa-test psql -U diting -d diting \
  -c "CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public; CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;"

# 2. 构建并迁移
make web-build && go build -o .tmp/diting-mfa ./cmd/diting
DATABASE_URL=postgres://diting:diting@127.0.0.1:55432/diting ./.tmp/diting-mfa migrate

# 3. 起服务
DATABASE_URL=postgres://diting:diting@127.0.0.1:55432/diting \
BIND_ADDR=127.0.0.1:9199 PUBLIC_ORIGIN=http://127.0.0.1:9199 \
WEBAUTHN_RP_ORIGIN=http://127.0.0.1:9199 WEBAUTHN_RP_ID=127.0.0.1 \
SESSION_COOKIE_SECURE=false ETL_SYNC_INTERVAL=100h SETUP_TOKEN=mfa-test-setup-token \
OTP_ENCRYPTION_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
./.tmp/diting-mfa serve

# 4. 初始化首个管理员（令牌头名是 X-Setup-Token，不是 X-DiTing-Setup-Token）
curl -X POST http://127.0.0.1:9199/api/v1/setup \
  -H 'Content-Type: application/json' -H 'X-DiTing-Request: 1' -H 'Origin: http://127.0.0.1:9199' \
  -H 'X-Setup-Token: mfa-test-setup-token' \
  -d '{"username":"admin","password":"Admin@12345","display_name":"管理员"}'
```

浏览器打开 `http://127.0.0.1:9199/login/` 即可按第 2 节逐项验证。
