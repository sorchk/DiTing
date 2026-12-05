# 谛听前端

Next.js（App Router）+ Tailwind v4 + shadcn/ui（Base UI 预设）写的纯静态前端，
构建产物由 Go 进程用 `embed.FS` 内嵌托管。

- 技术栈、目录说明、常用命令、与后端的接口对应关系：**`docs/web-frontend.md`**
- 快速命令：

```bash
pnpm install
pnpm dev        # 开发服务器 3000，/api 与 /mcp 代理到 127.0.0.1:9191
pnpm check      # Radix 检查 + ESLint + 类型检查 + 构建
```

- 约束：**禁止引入 Radix UI**（`pnpm check:radix` 会检查 `package.json` 与锁文件）。
