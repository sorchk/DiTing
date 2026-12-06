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
	// MetaReason 报告本次检索的结论分类（ok / no_match_for_product / …）。
	MetaReason = "com.diting/reason"
	// MetaPoolTruncated 报告候选池是否被上限截断。
	MetaPoolTruncated = "com.diting/pool-truncated"
	// MetaProductMatch 报告产品解析命中级别（alias / product / trigram）。
	MetaProductMatch = "com.diting/product-match"
)

// TransportName 是本实现对外声明的传输方式。
const TransportName = "streamable_http/" + ProtocolVersion

// ServerInstructions 是给 LLM 客户端的使用说明。
//
// 2026-07-28 把这段说明放到了 server/discover 结果里（2025-11-25 则在
// initialize 结果里），两处用同一份文案。
const ServerInstructions = "谛听本地漏洞情报服务：用 search_vulnerabilities 按软件名、版本与关键词检索漏洞，返回最匹配的若干条（含 PoC 信号与来源链接）；没有符合条件的漏洞时返回空结果并说明原因。"

// 缓存字段（SEP-2549 CacheableResult）。
//
// 2026-07-28 规范把 ttlMs / cacheScope 定为可缓存结果的**必填**字段：
// 客户端 SDK 按严格 schema 校验响应，缺任何一个都会把整个结果判为非法
// （表现为「工具清单加载失败、注册到 0 个工具」）。旧版（2025-11-25）的
// schema 没有这两个字段，因此只有协商到 2026-07-28 的客户端会踩到。
const (
	// ResultTTLMs 是结果的缓存存活时间（毫秒）。
	//
	// 取 0 表示「立即过期」：客户端仍会存储响应，但每次都回源重新拉取。
	// 工具清单与服务端能力会随版本变化，宁可多一次往返，也不让客户端
	// 拿着一份过期清单继续用。
	ResultTTLMs = 0
	// ResultCacheScope 是缓存作用域。
	//
	// 取 public 表示该结果与令牌无关、所有客户端内容一致，可以共享缓存。
	// 本服务的工具清单、能力声明与服务端信息都不随令牌变化，符合这一前提。
	ResultCacheScope = "public"
)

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
