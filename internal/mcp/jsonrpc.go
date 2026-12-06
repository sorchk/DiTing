package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/diting/diting/internal/search"
)

// JSON-RPC 错误码。
const (
	CodeParse                 = -32700
	CodeInvalidRequest        = -32600
	CodeMethodNotFound        = -32601
	CodeInvalidParams         = -32602
	CodeInternal              = -32603
	CodeHeaderMismatch        = -32020
	CodeUnsupportedProtocol   = -32022
	CodeMissingRequiredClient = -32021
)

// 方法名。
const (
	MethodDiscover  = "server/discover"
	MethodToolsList = "tools/list"
	MethodToolsCall = "tools/call"
)

// Request 是 JSON-RPC 请求。
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCError 是 JSON-RPC 错误。
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Error 实现 error 接口。
func (e *RPCError) Error() string {
	return fmt.Sprintf("JSON-RPC 错误 %d：%s", e.Code, e.Message)
}

// Response 是 JSON-RPC 响应。
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// TokenInfo 是 MCP 令牌信息。
//
// 单用户模式下令牌没有「归属用户」的概念，因此不含创建人字段。
type TokenInfo struct {
	ID   uuid.UUID
	Name string
}

// TokenVerifier 校验 MCP 令牌。
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*TokenInfo, error)
}

// ErrInvalidToken 表示令牌无效、已吊销或已过期。
// 三种原因统一返回该错误，不向外泄露差异。
var ErrInvalidToken = errors.New("令牌无效")

// AuditEvent 是一条审计事件。
//
// Username 的取值口径与 audit.Event 一致：用户操作写 DiTing，
// 系统触发留空（由 audit 包统一记成 system）。
type AuditEvent struct {
	Username   string
	MCPTokenID *uuid.UUID
	Action     string
	Detail     string
	IP         string
	// Duration 是本次工具调用的耗时（M2 验收要求审计可查耗时）。
	Duration time.Duration
	// ResultCount 是本次工具返回的条目数（get_vulnerability 记 1 或 0）。
	ResultCount int
	// Degraded / DegradedReason 记录本次调用的降级情况。
	Degraded       bool
	DegradedReason string
}

// AuditSink 记录审计事件。internal/audit.Recorder 满足该接口。
type AuditSink interface {
	Write(ctx context.Context, ev AuditEvent) error
}

// Deps 是 MCP 服务依赖。
type Deps struct {
	Search *search.Service
	Tokens TokenVerifier
	Audit  AuditSink

	ServerName    string
	ServerVersion string

	// AllowedOrigins 是允许的 Origin 白名单；为空表示不限制。
	AllowedOrigins []string
}

// HandleJSONRPC 处理一次 JSON-RPC 调用。
//
// 返回的 Response 里 Error 非 nil 表示协议级错误；返回 nil Response 表示通知（无需响应）。
func HandleJSONRPC(ctx context.Context, req Request, deps Deps) (*Response, error) {
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return errorResponse(req.ID, CodeInvalidRequest, "jsonrpc 版本必须是 2.0", nil), nil
	}
	if req.Method == "" {
		return errorResponse(req.ID, CodeInvalidRequest, "缺少 method", nil), nil
	}

	meta, err := requestMeta(req.Params)
	if err != nil {
		return errorResponse(req.ID, CodeInvalidParams, err.Error(), nil), nil
	}
	if v, ok := meta[MetaProtocolVersion]; !ok || v == nil || fmt.Sprintf("%v", v) == "" {
		return errorResponse(req.ID, CodeInvalidParams,
			fmt.Sprintf("请求 _meta 缺少 %s", MetaProtocolVersion), nil), nil
	} else if got := fmt.Sprintf("%v", v); got != ProtocolVersion {
		return errorResponse(req.ID, CodeUnsupportedProtocol,
			fmt.Sprintf("不支持的协议版本 %q，本服务仅支持 %s", got, ProtocolVersion),
			map[string]any{"supported": []string{ProtocolVersion}, "requested": got}), nil
	}
	if _, ok := meta[MetaClientCapabilities]; !ok {
		return errorResponse(req.ID, CodeInvalidParams,
			fmt.Sprintf("请求 _meta 缺少 %s", MetaClientCapabilities), nil), nil
	}

	switch req.Method {
	case MethodDiscover:
		return discoverResponse(req.ID, deps), nil
	case MethodToolsList:
		return toolsListResponse(req.ID, deps), nil
	case MethodToolsCall:
		return toolsCallResponse(ctx, req, deps)
	default:
		return errorResponse(req.ID, CodeMethodNotFound,
			fmt.Sprintf("未知方法 %q，本服务支持的协议版本为 %s，支持的方法：%s、%s、%s",
				req.Method, ProtocolVersion, MethodDiscover, MethodToolsList, MethodToolsCall), nil), nil
	}
}

// requestMeta 取出请求 _meta。
func requestMeta(params json.RawMessage) (map[string]any, error) {
	if len(params) == 0 {
		return nil, errors.New("请求缺少 params")
	}
	var p struct {
		Meta map[string]any `json:"_meta"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, fmt.Errorf("解析 params 失败：%w", err)
	}
	if p.Meta == nil {
		return map[string]any{}, nil
	}
	return p.Meta, nil
}

// discoverResponse 构造 server/discover 响应。
func discoverResponse(id json.RawMessage, deps Deps) *Response {
	name := deps.ServerName
	if name == "" {
		name = "diting"
	}
	version := deps.ServerVersion
	if version == "" {
		version = "0.6.0"
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"resultType":        "complete",
			"supportedVersions": []string{ProtocolVersion},
			"protocolVersion":   ProtocolVersion,
			"capabilities":      map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":        ServerMeta(name, version),
			MetaServerInfo:      ServerMeta(name, version),
			"instructions":      ServerInstructions,
			// SEP-2549：可缓存结果必须带 ttlMs 与 cacheScope。
			"ttlMs":      ResultTTLMs,
			"cacheScope": ResultCacheScope,
			"_meta":      mergeMetaEnhancement(map[string]any{}, deps, nil),
		},
	}
}

// toolsListResponse 构造 tools/list 响应。
func toolsListResponse(id json.RawMessage, deps Deps) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"resultType": "complete",
			"tools":      toolDefinitions(),
			// SEP-2549：工具清单是可缓存结果，必须带 ttlMs 与 cacheScope。
			// 缺失时严格 schema 的客户端会把整个响应判为非法，
			// 表现为「一个工具都没注册」。
			"ttlMs":      ResultTTLMs,
			"cacheScope": ResultCacheScope,
			"_meta":      mergeMetaEnhancement(map[string]any{}, deps, nil),
		},
	}
}

// toolResult 是一次工具调用的结果，与协议版本无关。
//
// 两个版本的工具信封不同（2026-07-28 带 resultType、旧版不带），所以只共享
// 执行逻辑，信封由各自的响应构造函数拼装。
type toolResult struct {
	// Payload 是结构化结果（2026-07-28 写进 structuredContent，旧版同样写进
	// structuredContent；为 nil 时省略该字段）。
	Payload any
	// IsError 表示工具级失败（MCP 的 isError 语义），不是协议错误。
	IsError bool
	// Text 覆盖默认的文本内容（默认取 Payload 的 JSON）；仅 IsError 时用。
	Text string
	// Enhancement 是本次调用的检索增强状态，用于回填 _meta（M2-05）。
	//
	// 为 nil 时按「未生效增强」上报，与 M1 行为一致。
	Enhancement *EnhancementState
}

// EnhancementState 是一次工具调用后的增强状态（§8.3 的 _meta 三个键）。
type EnhancementState struct {
	// Status 取值 none / embedding / embedding_rerank。
	Status string
	// Degraded 表示是否处于降级状态。
	Degraded bool
	// Reason 是降级原因（未降级时为空串）。
	Reason string
}

// executeTool 执行一次工具调用。返回的 RPCError 非 nil 表示协议级错误
// （未知工具、参数不合法、服务内部错误）。
func executeTool(ctx context.Context, name string, args map[string]any, deps Deps) (toolResult, *RPCError) {
	switch name {
	case ToolSearchVulnerabilities:
		q, err := searchQueryFromArgs(args)
		if err != nil {
			return toolResult{}, &RPCError{Code: CodeInvalidParams, Message: err.Error()}
		}
		if deps.Search == nil {
			return toolResult{}, &RPCError{Code: CodeInternal, Message: "检索服务不可用"}
		}
		res, err := deps.Search.Search(ctx, q)
		if err != nil {
			return toolResult{}, &RPCError{Code: CodeInternal, Message: fmt.Sprintf("检索失败：%v", err)}
		}
		return toolResult{
			Payload: res,
			Enhancement: &EnhancementState{
				Status:   res.EnhancementStatus,
				Degraded: res.Degraded,
				Reason:   res.DegradedReason,
			},
		}, nil

	case ToolGetVulnerability:
		id, err := stringArg(args, "id")
		if err != nil {
			return toolResult{}, &RPCError{Code: CodeInvalidParams, Message: err.Error()}
		}
		if deps.Search == nil {
			return toolResult{}, &RPCError{Code: CodeInternal, Message: "检索服务不可用"}
		}
		item, ok, err := deps.Search.Get(ctx, id)
		if err != nil {
			return toolResult{}, &RPCError{Code: CodeInternal, Message: fmt.Sprintf("查询失败：%v", err)}
		}
		if !ok {
			// 查不到不是协议错误，用 isError 让客户端把提示展示给模型。
			return toolResult{IsError: true, Text: fmt.Sprintf("未找到漏洞 %s", id)}, nil
		}
		return toolResult{Payload: item}, nil

	default:
		return toolResult{}, &RPCError{
			Code:    CodeInvalidParams,
			Message: fmt.Sprintf("未知工具 %q", name),
		}
	}
}

// toolsCallResponse 处理 tools/call（2026-07-28 信封）。
func toolsCallResponse(ctx context.Context, req Request, deps Deps) (*Response, error) {
	name, args, err := toolCallParams(req.Params)
	if err != nil {
		return errorResponse(req.ID, CodeInvalidParams, err.Error(), nil), nil
	}

	res, rpcErr := executeTool(ctx, name, args, deps)
	if rpcErr != nil {
		return &Response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}, nil
	}

	result := map[string]any{
		"resultType": "complete",
		"_meta":      mergeMetaEnhancement(map[string]any{}, deps, res.Enhancement),
	}
	text := res.Text
	if res.Payload != nil {
		raw, err := json.Marshal(res.Payload)
		if err != nil {
			return errorResponse(req.ID, CodeInternal, fmt.Sprintf("序列化结果失败：%v", err), nil), nil
		}
		result["structuredContent"] = res.Payload
		if text == "" {
			text = string(raw)
		}
	}
	if text == "" {
		text = "（无内容）"
	}
	result["content"] = []any{map[string]any{"type": "text", "text": text}}
	if res.IsError {
		result["isError"] = true
	}
	return &Response{JSONRPC: "2.0", ID: req.ID, Result: result}, nil
}

// mergeMetaEnhancement 合并服务端元数据与增强状态元数据。
//
// state 为 nil 时按「未生效增强」上报（discover / tools/list 与 M1 行为一致）；
// tools/call 传入本次检索的真实增强状态（M2-05）。
func mergeMetaEnhancement(base map[string]any, deps Deps, state *EnhancementState) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	name := deps.ServerName
	if name == "" {
		name = "diting"
	}
	version := deps.ServerVersion
	if version == "" {
		version = "0.6.0"
	}
	base[MetaServerInfo] = ServerMeta(name, version)
	// 回显协商后的协议版本，客户端可直接确认双方版本一致。
	base[MetaProtocolVersion] = ProtocolVersion

	status, degraded, reason := "none", false, ""
	if state != nil {
		if state.Status != "" {
			status = state.Status
		}
		degraded = state.Degraded
		reason = state.Reason
	}
	for k, v := range EnhancementMeta(status, degraded, reason) {
		base[k] = v
	}
	return base
}

// errorResponse 构造错误响应。
func errorResponse(id json.RawMessage, code int, message string, data any) *Response {
	return &Response{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &RPCError{Code: code, Message: message, Data: data},
	}
}
