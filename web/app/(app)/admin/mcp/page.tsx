"use client";

// MCP 服务页：上半部分是服务能力（支持的 MCP 工具 + 试调表单），
// 下半部分是接入凭据（MCP 令牌）。
//
// 对应接口：
//   GET  /api/v1/mcp/tools        列出工具
//   POST /api/v1/mcp/tools/test   试调工具
//   GET  /api/v1/mcp-tokens       列出令牌
//   POST /api/v1/mcp-tokens       创建令牌
//   POST /api/v1/mcp-tokens/:id/revoke 吊销令牌

import { Protected } from "@/components/protected";

import { McpToolPanel } from "./tool-panel";
import { McpTokenPanel } from "./token-panel";

/** MCP 服务页主体。 */
function McpServiceAdmin() {
  return (
    <div className="flex flex-col gap-6">
      <McpToolPanel />
      <McpTokenPanel />
    </div>
  );
}

/** MCP 服务页。 */
export default function McpServicePage() {
  return (
    <Protected>
      <McpServiceAdmin />
    </Protected>
  );
}
