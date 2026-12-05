"use client";

// MCP 令牌管理（仅管理员）：后端路由尚未实现，先给出结构与说明。

import { PendingPanel } from "@/components/pending-panel";
import { Protected } from "@/components/protected";

/** MCP 令牌管理页。 */
export default function McpTokensPage() {
  return (
    <Protected adminOnly>
      <PendingPanel
        title="MCP 令牌"
        description="管理用于 MCP 接入的 Bearer 令牌：创建、设置有效期、吊销与查看最近使用时间。"
        endpoints={[
          { method: "GET", path: "/mcp-tokens", note: "列出令牌" },
          { method: "POST", path: "/mcp-tokens", note: "创建令牌，仅返回一次明文" },
          { method: "PATCH", path: "/mcp-tokens/:id", note: "调整有效期与备注" },
          { method: "DELETE", path: "/mcp-tokens/:id", note: "吊销令牌" },
        ]}
      />
    </Protected>
  );
}
