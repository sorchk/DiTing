package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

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
type TokenInfo struct {
	ID        uuid.UUID
	Name      string
	CreatedBy uuid.UUID
}

// TokenVerifier 校验 MCP 令牌。
type TokenVerifier interface {
	Verify(ctx context.Context, token string) (*TokenInfo, error)
}

// ErrInvalidToken 表示令牌无效、已吊销或已过期。
// 三种原因统一返回该错误，不向外泄露差异。
var ErrInvalidToken = errors.New("令牌无效")

// AuditEvent 是一条审计事件。
type AuditEvent struct {
	UserID     *uuid.UUID
	MCPTokenID *uuid.UUID
	Action     string
	Detail     string
	IP         string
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
		version = "0.1.0"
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
			"_meta":             mergeMeta(map[string]any{}, deps),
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
			"_meta":      mergeMeta(map[string]any{}, deps),
		},
	}
}

// toolsCallResponse 处理 tools/call。
func toolsCallResponse(ctx context.Context, req Request, deps Deps) (*Response, error) {
	name, args, err := toolCallParams(req.Params)
	if err != nil {
		return errorResponse(req.ID, CodeInvalidParams, err.Error(), nil), nil
	}

	var payload any
	switch name {
	case "search_vulnerabilities":
		q, err := searchQueryFromArgs(args)
		if err != nil {
			return errorResponse(req.ID, CodeInvalidParams, err.Error(), nil), nil
		}
		if deps.Search == nil {
			return errorResponse(req.ID, CodeInternal, "检索服务不可用", nil), nil
		}
		res, err := deps.Search.Search(ctx, q)
		if err != nil {
			return errorResponse(req.ID, CodeInternal, fmt.Sprintf("检索失败：%v", err), nil), nil
		}
		payload = res
	case "get_vulnerability":
		id, err := stringArg(args, "id")
		if err != nil {
			return errorResponse(req.ID, CodeInvalidParams, err.Error(), nil), nil
		}
		if deps.Search == nil {
			return errorResponse(req.ID, CodeInternal, "检索服务不可用", nil), nil
		}
		item, ok, err := deps.Search.Get(ctx, id)
		if err != nil {
			return errorResponse(req.ID, CodeInternal, fmt.Sprintf("查询失败：%v", err), nil), nil
		}
		if !ok {
			return &Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"resultType": "complete",
					"content": []any{map[string]any{
						"type": "text",
						"text": fmt.Sprintf("未找到漏洞 %s", id),
					}},
					"isError": true,
					"_meta":   mergeMeta(map[string]any{}, deps),
				},
			}, nil
		}
		payload = item
	default:
		return errorResponse(req.ID, CodeInvalidParams,
			fmt.Sprintf("未知工具 %q", name), nil), nil
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return errorResponse(req.ID, CodeInternal, fmt.Sprintf("序列化结果失败：%v", err), nil), nil
	}
	return &Response{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"resultType": "complete",
			"content": []any{map[string]any{
				"type": "text",
				"text": string(raw),
			}},
			"structuredContent": payload,
			"_meta":             mergeMeta(map[string]any{}, deps),
		},
	}, nil
}

// mergeMeta 合并服务端元数据与增强状态元数据。
func mergeMeta(base map[string]any, deps Deps) map[string]any {
	if base == nil {
		base = map[string]any{}
	}
	name := deps.ServerName
	if name == "" {
		name = "diting"
	}
	version := deps.ServerVersion
	if version == "" {
		version = "0.1.0"
	}
	base[MetaServerInfo] = ServerMeta(name, version)
	// 回显协商后的协议版本，客户端可直接确认双方版本一致。
	base[MetaProtocolVersion] = ProtocolVersion
	for k, v := range EnhancementMeta("none", false, "") {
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
