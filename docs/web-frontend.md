# 前端开发说明

谛听的前端是 **Next.js（App Router）+ shadcn/ui（Base UI 预设）** 的纯静态前端，
构建产物由 Go 进程用 `embed.FS` 打包进二进制，运维只需要部署一个可执行文件。

本文件说明前端怎么跑、跟后端怎么联调、哪些功能还等着后端接口。

---

## 1. 技术栈与硬约束

| 项 | 取值 | 说明 |
| --- | --- | --- |
| 框架 | Next.js 16（App Router） | `output: 'export'` 纯静态导出，无 middleware / server actions / 动态路由参数 |
| UI | shadcn/ui + `@base-ui/react` | **禁止使用 Radix UI**（设计文档 §12、PRD「依赖纯净度」） |
| 样式 | Tailwind CSS v4 | 经 Turbopack 的 `@tailwindcss/turbopack` loader 加载 |
| 组件目录 | `web/components/ui/` | shadcn 组件，用 `npx shadcn@latest add <组件>` 追加 |
| 包管理 | pnpm | 锁文件为 `web/pnpm-lock.yaml` |
| 图标 | lucide-react | |
| 提示/通知 | sonner | |

**Radix 检查**：`web/scripts/check-no-radix.mjs` 会扫描 `package.json` 与锁文件里的
`@radix-ui/*`，发现即失败；`pnpm check` 与 CI 都会跑它（`make web-check`）。

---

## 2. 目录结构

```
web/
├── app/                     路由（App Router）
│   ├── layout.tsx           根布局：lang=zh-CN，挂 Providers
│   ├── globals.css          Tailwind 入口 + 主题变量
│   ├── page.tsx             / → 重定向到 /search
│   ├── login/page.tsx       登录页（只填密码 + OTP/Passkey/恢复码入口）
│   ├── setup/page.tsx       系统初始化页（显示名 + 密码 + 初始化令牌）
│   └── (app)/               需要登录的页面组，统一套 AppShell
│       ├── layout.tsx       顶栏 + 用户菜单
│       ├── search/page.tsx  漏洞检索
│       ├── profile/page.tsx 个人中心（改密 / OTP / Passkey / 恢复码）
│       └── admin/           管理页（mcp / etl / settings / audit / export）
├── components/              自研组件（app-shell / protected / providers / pending-panel …）
│   └── ui/                  shadcn 生成的组件
├── lib/                     api.ts（请求封装）、types.ts（接口类型）、format.ts（枚举文案）
├── scripts/check-no-radix.mjs
├── next.config.ts           静态导出配置 + 开发期代理 + Turbopack Tailwind loader
└── components.json          shadcn 配置（style: base-nova）
```

`internal/web/dist/` 是前端产物的拷贝目录（由 `make web-build` 生成），Go 用
`//go:embed all:dist` 把它打进二进制；目录里除 `.gitkeep` 外的内容不入库。

---

## 3. 常用命令

```bash
# 前端独立命令（在 web/ 目录执行，或用 make 包装）
pnpm install        # 安装依赖
pnpm dev            # 开发服务器 3000，/api 与 /mcp 代理到 127.0.0.1:9191
pnpm build          # 静态导出到 web/out/
pnpm lint           # ESLint
pnpm typecheck      # tsc --noEmit
pnpm check:radix    # Radix 依赖检查
pnpm check          # radix + lint + typecheck + build

# 仓库根目录的包装目标
make web-install    # 安装前端依赖
make web-build      # 构建前端并拷贝到 internal/web/dist
make web-dev        # 启动前端开发服务器
make web-check      # 前端静态检查全集
```

前端要 Node.js 20+ 与 pnpm。后端联调时先 `./bin/diting serve` 起 9191，再 `make web-dev`。

**代理地址**：开发服务器默认把 `/api/*` 与 `/mcp` 转发到 `http://127.0.0.1:9191`，
可用环境变量覆盖：`DITING_API_ORIGIN=http://其它地址:9191 pnpm dev`。

---

## 4. 与后端的约定

### 4.1 请求封装

`web/lib/api.ts` 统一封装：

- 前缀 `/api/v1`，写操作自动带 `X-DiTing-Request: 1`（后端 CSRF 守卫要求）。
- 全部请求带 Cookie（会话 Cookie 名 `diting_session`，HttpOnly）。
- 错误体 `{"error":{"code","message"}}` 解析成 `ApiError`，`isUnauthorized` /
  `isPasswordChangeRequired` 供页面分支使用。

### 4.2 鉴权与路由守卫

`web/components/protected.tsx`：

- 未登录 → 跳 `/login`；
- `must_change_password` → 跳 `/profile`（改密前只能调改密接口）。

### 4.3 页面与接口对应

| 页面 | 状态 | 用到的接口 |
| --- | --- | --- |
| `/setup` | 已实现 | `POST /api/v1/setup`（`{password,display_name,bootstrap_token}`） |
| `/login` | 已实现 | `POST /api/v1/auth/login`（`{password}`，单用户模式不填用户名）；`POST /api/v1/auth/login/otp`、`/auth/login/recovery`、`/auth/login/passkey/options` + `/auth/login/passkey/verify`（二次因子与免密登录）；`GET /api/v1/auth/passkey/status`（决定是否显示 Passkey 入口） |
| `/search` | 已实现 | `POST /api/v1/vulnerabilities/search` |
| `/profile` | 已实现 | `POST /api/v1/profile/password`、`PATCH /api/v1/profile`、`GET /api/v1/profile/factors`；`POST /api/v1/profile/otp/setup`、`/otp/confirm`、`/otp/disable`；`POST /api/v1/profile/recovery/regenerate`；`GET /api/v1/profile/passkeys`、`POST /profile/passkeys/options` + `/profile/passkeys/verify`（注册）、`POST /profile/passkeys/reauth` + `DELETE /profile/passkeys/:id`（删除，需密码 + 该 Passkey 验证） |
| `/admin/mcp` | 已实现 | `GET /api/v1/mcp/tools`（MCP 工具清单）、`POST /api/v1/mcp/tools/test`（工具试调，请求体 `{name, arguments}`）、`GET/POST /api/v1/mcp-tokens`、`POST /api/v1/mcp-tokens/:id/revoke`；旧地址 `/admin/tokens` 自动跳转到本页 |
| `/admin/etl` | 已实现 | `GET /api/v1/etl/sources`、`POST /api/v1/etl/sources/:name/sync`、`POST /api/v1/etl/sources/:name/import`（上传官方 XML 包，当前只有 CNNVD）、`GET /api/v1/etl/backfill` |
| `/admin/settings` | 已实现 | `GET /api/v1/settings`（按元数据渲染）、`PATCH /api/v1/settings`（保存 / 清除单项）、`POST /api/v1/settings/test`（连通性测试） |
| `/admin/audit` | 已实现 | `GET /api/v1/audit-logs`（按动作 / 时间 / 用户名只读查询） |

「占位」= 页面用 `components/pending-panel.tsx` 列出将要调用的接口，接口就绪后替换为真实实现。

### 4.4 检索页字段口径

- 请求体字段：`software_name` / `version` / `keyword` / `sort` / `page` / `page_size` / `include_withdrawn`。
- 排序取值：`cvss` / `published_desc` / `published_asc` / `type`。
- 响应 `enhancement_status` 在 M1 恒为 `none`；M2 语义检索上线后会出现 `embedding` / `embedding_rerank`，
  届时 `degraded=true` 与 `degraded_reason` 会给出降级原因（如 `embedding_not_configured`）。
- `version_match` 取值 `exact` / `range` / `unknown` / `none`，界面文案见 `lib/format.ts`；
  `unknown` 会在表格里提示「版本未能校验」。

---

## 5. 静态托管

- `make web-build` 产出 `web/out/`，拷贝到 `internal/web/dist/`。
- `internal/web` 用 `embed.FS` 打包，`cmd/diting/serve.go` 把 `/*` 挂到该处理器：
  - 目录式路由（`/login/`、`/search/`）由 `http.FileServer` 命中目录里的 `index.html`；
  - `/_next/static/**` 长缓存（内容哈希），HTML 入口不缓存；
  - 未命中的路径返回 `404.html`（状态码 404）；
  - `/api/**` 与 `/mcp` 前缀的未命中路径返回 JSON 错误体，不返回 HTML。
- 前端没构建时（`internal/web/dist` 里没有 `index.html`），服务照常启动，根路径给出
  「执行 make web-build」的提示页。

---

## 6. 还没做的部分

- 语义检索 / Rerank 开关（M2 后端就绪后打开开关与降级提示）。

已经做掉的部分（v0.6.0 起）：

- 登录页的 OTP / 恢复码二次因子（后端 `/auth/login/otp`、`/auth/login/recovery`）。
- 登录页的 Passkey 入口：免密登录（`/auth/login/passkey/options` + `/auth/login/passkey/verify`，可发现凭据）与作为第二因子的 Passkey 校验；浏览器不支持 WebAuthn 或服务端未启用时自动隐藏入口。
- 个人中心的 OTP 二维码绑定、恢复码重新生成、Passkey 注册（多设备命名）与删除（需当前密码 + 该 Passkey 一次验证）。
