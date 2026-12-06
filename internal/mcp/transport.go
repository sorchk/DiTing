package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// MaxBodyBytes 是请求体大小上限（1 MiB）。
const MaxBodyBytes = 1 << 20

// 头名。
const (
	HeaderMcpMethod       = "Mcp-Method"
	HeaderMcpName         = "Mcp-Name"
	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderWWWAuthenticate = "WWW-Authenticate"
	Realm                 = "diting"
)

// Handler 是 MCP 的 HTTP 传输层。
type Handler struct {
	Deps Deps

	// mu 与 sessions 服务于 2025-11-25 兼容层的协议级会话
	// （2026-07-28 是无状态协议，严格路径不使用它们）。
	mu       sync.Mutex
	sessions map[string]time.Time
}

// NewHandler 构造 MCP HTTP 处理器。
func NewHandler(deps Deps) *Handler {
	return &Handler{Deps: deps}
}

// ServeHTTP 按 MCP 2026-07-28 Streamable HTTP 规范处理请求。
//
// 处理顺序（顺序决定状态码，不能随意调整）：
//  1. 非 POST → 405；
//  2. 请求体超限 → 413；
//  3. 认证失败 → 401；
//  4. Origin 不在白名单 → 403；
//  5. 请求体不是合法 JSON → 400；
//  6. Mcp-Method 头缺失或与 body 不一致 → 400 + -32020；
//  7. tools/call 的 Mcp-Name 头缺失或不一致 → 400 + -32020；
//  8. MCP-Protocol-Version 头缺失、与 body 不一致 → 400 + -32020；
//     _meta 缺 protocolVersion / clientCapabilities → 400 + -32602；
//     版本本身不受支持 → 400 + -32022；
//  9. 通知（无 id）→ 202 且无响应体；
//
// 10. 交给 JSON-RPC 分发。
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSONRPCError(w, http.StatusMethodNotAllowed,
			CodeInvalidRequest, "MCP 端点只接受 POST", nil)
		return
	}

	if r.ContentLength > MaxBodyBytes {
		writeJSONRPCError(w, http.StatusRequestEntityTooLarge,
			CodeInvalidRequest, "请求体超过 1 MiB 上限", nil)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, CodeParse, "读取请求体失败", nil)
		return
	}
	if len(body) > MaxBodyBytes {
		writeJSONRPCError(w, http.StatusRequestEntityTooLarge,
			CodeInvalidRequest, "请求体超过 1 MiB 上限", nil)
		return
	}

	tokenInfo, ok := h.authenticate(r)
	if !ok {
		writeUnauthorized(w)
		return
	}

	if !h.originAllowed(r) {
		writeJSONRPCError(w, http.StatusForbidden,
			CodeInvalidRequest, "Origin 不在白名单", nil)
		return
	}

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, CodeParse, "请求体不是合法 JSON", nil)
		return
	}

	// 2025-11-25 及更早的客户端走兼容层（见 legacy.go 的分流口径）。
	if h.isLegacyRequest(r, req) {
		h.serveLegacy(w, r, req, tokenInfo)
		return
	}

	// Mcp-Method 头必须存在且与 body 一致。
	headerMethod := decodeSentinel(r.Header.Get(HeaderMcpMethod))
	if headerMethod == "" {
		writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
			"缺少 "+HeaderMcpMethod+" 头",
			map[string]any{"header": HeaderMcpMethod})
		return
	}
	if headerMethod != req.Method {
		writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
			HeaderMcpMethod+" 头与请求体 method 不一致",
			map[string]any{"header": HeaderMcpMethod, "headerValue": headerMethod, "bodyValue": req.Method})
		return
	}

	// tools/call 需要 Mcp-Name 头。
	if req.Method == MethodToolsCall {
		name, _, err := toolCallParams(req.Params)
		if err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, CodeInvalidParams, err.Error(), nil)
			return
		}
		headerName := decodeSentinel(r.Header.Get(HeaderMcpName))
		if headerName == "" {
			writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
				"缺少 "+HeaderMcpName+" 头",
				map[string]any{"header": HeaderMcpName})
			return
		}
		if headerName != name {
			writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
				HeaderMcpName+" 头与请求体工具名不一致",
				map[string]any{"header": HeaderMcpName, "headerValue": headerName, "bodyValue": name})
			return
		}
	}

	// 协议版本与 _meta 必填字段。
	//
	// 2026-07-28 的口径要分清两件事：
	//   - 头与 body 对不上（含头缺失）→ HeaderMismatch（-32020）；
	//   - 版本本身不受支持 → UnsupportedProtocolVersion（-32022）。
	// 若把「头缺失」当成「版本不支持」，客户端会误以为换版本就能重试。
	meta, err := requestMeta(req.Params)
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, CodeInvalidParams, err.Error(), nil)
		return
	}

	headerVersion := decodeSentinel(r.Header.Get(HeaderProtocolVersion))
	if headerVersion == "" {
		writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
			"缺少 "+HeaderProtocolVersion+" 头",
			map[string]any{"header": HeaderProtocolVersion})
		return
	}

	// protocolVersion 与 clientCapabilities 都是 _meta 必填字段，
	// 缺失或类型不对属 malformed request，按 Invalid params（-32602）拒绝。
	bodyVersion, _ := meta[MetaProtocolVersion].(string)
	if bodyVersion == "" {
		writeJSONRPCError(w, http.StatusBadRequest, CodeInvalidParams,
			"请求 _meta 缺少 "+MetaProtocolVersion,
			map[string]any{"field": MetaProtocolVersion})
		return
	}
	caps, ok := meta[MetaClientCapabilities]
	if !ok {
		writeJSONRPCError(w, http.StatusBadRequest, CodeInvalidParams,
			"请求 _meta 缺少 "+MetaClientCapabilities,
			map[string]any{"field": MetaClientCapabilities})
		return
	}
	if _, isObject := caps.(map[string]any); !isObject {
		writeJSONRPCError(w, http.StatusBadRequest, CodeInvalidParams,
			"请求 _meta 的 "+MetaClientCapabilities+" 必须是对象",
			map[string]any{"field": MetaClientCapabilities})
		return
	}

	if bodyVersion != ProtocolVersion {
		writeJSONRPCError(w, http.StatusBadRequest, CodeUnsupportedProtocol,
			"不支持的协议版本 "+bodyVersion,
			map[string]any{"supported": []string{ProtocolVersion}, "requested": bodyVersion})
		return
	}
	if headerVersion != bodyVersion {
		writeJSONRPCError(w, http.StatusBadRequest, CodeHeaderMismatch,
			HeaderProtocolVersion+" 头与请求体协议版本不一致",
			map[string]any{
				"supported":   []string{ProtocolVersion},
				"requested":   bodyVersion,
				"header":      headerVersion,
				"headerValue": headerVersion,
				"bodyValue":   bodyVersion,
			})
		return
	}

	// 通知（无 id）不返回响应体。
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	start := time.Now()
	resp, err := HandleJSONRPC(r.Context(), req, h.Deps)
	if err != nil {
		writeJSONRPCError(w, http.StatusInternalServerError, CodeInternal, err.Error(), nil)
		return
	}
	if resp == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	h.audit(r.Context(), tokenInfo, req, start)

	if resp.Error != nil {
		writeJSONRPCError(w, statusForCode(resp.Error.Code), resp.Error.Code,
			resp.Error.Message, resp.Error.Data)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// authenticate 校验 Bearer 令牌；失败时返回 false。
func (h *Handler) authenticate(r *http.Request) (*TokenInfo, bool) {
	raw := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if raw == "" || !strings.HasPrefix(raw, prefix) {
		return nil, false
	}
	token := strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	if token == "" || h.Deps.Tokens == nil {
		return nil, false
	}
	info, err := h.Deps.Tokens.Verify(r.Context(), token)
	if err != nil || info == nil {
		return nil, false
	}
	return info, true
}

// originAllowed 判断 Origin 是否被接受。空白名单表示不限制。
func (h *Handler) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || len(h.Deps.AllowedOrigins) == 0 {
		return true
	}
	for _, allowed := range h.Deps.AllowedOrigins {
		if allowed == "*" || strings.EqualFold(strings.TrimRight(allowed, "/"), strings.TrimRight(origin, "/")) {
			return true
		}
	}
	return false
}

// audit 记录一次工具调用。
//
// M2 验收要求「工具调用审计可查到令牌与耗时」，因此这里带上 Duration 与结果数；
// 令牌通过 MCPTokenID 关联，不写明文。
func (h *Handler) audit(ctx context.Context, info *TokenInfo, req Request, start time.Time) {
	if h.Deps.Audit == nil || info == nil {
		return
	}
	if req.Method != MethodToolsCall {
		return
	}
	name, _, err := toolCallParams(req.Params)
	if err != nil {
		name = ""
	}
	ev := AuditEvent{
		MCPTokenID: &info.ID,
		Action:     "mcp.tool_call",
		Detail:     req.Method + " " + name,
		Duration:   time.Since(start),
	}
	_ = h.Deps.Audit.Write(ctx, ev)
}

// writeUnauthorized 写出 401 与 WWW-Authenticate 头。
//
// 不带 resource_metadata 参数：本服务用静态命名令牌认证，
// 不提供 OAuth 资源服务器元数据，避免客户端误走授权发现流程。
func writeUnauthorized(w http.ResponseWriter) {
	w.Header().Set(HeaderWWWAuthenticate, `Bearer realm="`+Realm+`", error="invalid_token"`)
	writeJSONRPCError(w, http.StatusUnauthorized, CodeInvalidRequest, "缺少或无效的访问令牌", nil)
}

// statusForCode 把 JSON-RPC 错误码映射成 HTTP 状态码。
func statusForCode(code int) int {
	switch code {
	case CodeMethodNotFound:
		return http.StatusNotFound
	case CodeInvalidParams, CodeInvalidRequest, CodeParse, CodeHeaderMismatch, CodeUnsupportedProtocol:
		return http.StatusBadRequest
	case CodeInternal:
		return http.StatusInternalServerError
	default:
		return http.StatusOK
	}
}

// writeJSONRPCError 写出带 JSON-RPC 错误体的响应。
func writeJSONRPCError(w http.ResponseWriter, status, code int, message string, data any) {
	writeJSON(w, status, &Response{
		JSONRPC: "2.0",
		Error:   &RPCError{Code: code, Message: message, Data: data},
	})
}

// writeJSON 写出 JSON 响应。
func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "序列化响应失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

// decodeSentinel 解码规范中的哨兵形式（=?base64?...?=）。
func decodeSentinel(v string) string {
	if v == "" {
		return ""
	}
	const prefix = "=?base64?"
	const suffix = "?="
	if strings.HasPrefix(v, prefix) && strings.HasSuffix(v, suffix) {
		raw, err := base64.StdEncoding.DecodeString(v[len(prefix) : len(v)-len(suffix)])
		if err != nil {
			return v
		}
		return string(raw)
	}
	return v
}

// errUnsupported 保留给未来扩展。
var errUnsupported = errors.New("不支持的操作")
