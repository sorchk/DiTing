// Package mcp 实现 MCP（Model Context Protocol）2026-07-28 规范的 Streamable HTTP 服务端。
//
// 规范要点（对齐 2026-07-28）：
//   - 单一 HTTP 端点，只接受 POST；GET/DELETE 返回 405。
//   - 每个 POST 必须带 MCP-Protocol-Version 头，且与 body _meta 的
//     io.modelcontextprotocol/protocolVersion 一致，否则 400 + -32020。
//   - 请求必须带 Mcp-Method 头，且与 body 的 method 一致，否则 400 + -32020。
//   - tools/call、resources/read、prompts/get 必须带 Mcp-Name 头。
//   - _meta 的 protocolVersion 与 clientCapabilities 为必填，缺失 → 400 + -32602。
//   - 版本本身不受支持 → 400 + -32022（与头不一致区分开）。
//   - Origin 头存在且不在白名单时返回 403。
//   - 通知（无 id）返回 202 且无响应体。
//   - 无状态：不依赖同一连接上的先前请求。
package mcp

// ProtocolVersion 是本服务支持的 MCP 协议版本。
const ProtocolVersion = "2026-07-28"

// Meta 键名。
const (
	// MetaServerInfo 是规范保留的服务端信息键。
	MetaServerInfo = "io.modelcontextprotocol/serverInfo"
	// MetaProtocolVersion 是请求体中携带协议版本的保留键。
	MetaProtocolVersion = "io.modelcontextprotocol/protocolVersion"
	// MetaClientCapabilities 是请求体中携带客户端能力的保留键。
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	// MetaClientInfo 是请求体中携带客户端信息的保留键。
	MetaClientInfo = "io.modelcontextprotocol/clientInfo"

	// MetaEnhancementStatus 报告检索增强状态（M1 恒为 none）。
	MetaEnhancementStatus = "com.diting/enhancement-status"
	// MetaDegraded 报告服务是否处于降级状态。
	MetaDegraded = "com.diting/degraded"
	// MetaDegradedReason 报告降级原因。
	MetaDegradedReason = "com.diting/degraded-reason"
	// MetaTransport 报告传输方式与协议版本。
	MetaTransport = "com.diting/transport"
)

// TransportName 是本实现对外声明的传输方式。
const TransportName = "streamable_http/" + ProtocolVersion

// ServerMeta 构造 io.modelcontextprotocol/serverInfo 元数据。
func ServerMeta(name, version string) map[string]any {
	return map[string]any{
		"name":    name,
		"version": version,
	}
}

// EnhancementMeta 构造检索增强状态元数据。
func EnhancementMeta(status string, degraded bool, reason string) map[string]any {
	return map[string]any{
		MetaEnhancementStatus: status,
		MetaDegraded:          degraded,
		MetaDegradedReason:    reason,
		MetaTransport:         TransportName,
	}
}
