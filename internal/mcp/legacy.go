package mcp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// 本文件实现 MCP 2025-11-25 及更早版本的兼容层（initialize 握手 + Mcp-Session-Id 会话）。
//
// 为什么需要它
// 2026-07-28 把协议改成了无状态单端点：握手方法 initialize 被 server/discover 取代，
// 协议级会话（Mcp-Session-Id）被取消，方法名与工具名提升为必填 HTTP 头。
// 但官方 SDK 与它驱动的客户端（MCP Inspector、Claude Desktop 等）目前仍停留在
// 2025-11-25，只会发 initialize 且不带任何 Mcp-* 头。若严格按 2026-07-28 回绝，
// 这些客户端根本无法连接，M1-19「MCP Inspector 实测」无从验收。
//
// 分流口径（在 ServeHTTP 里、认证与 Origin 校验之后判定）
//   - 版本头是 2026-07-28，或没有该头但 body _meta 声明 2026-07-28 → 严格路径
//     （后者是为了让"新版客户端漏带请求头"得到明确的 -32020，而不是被静默降级）；
//   - 版本头是已知旧版本（2025-11-25 等）→ 兼容层。官方 SDK 握手后会自行补发
//     该头，此时必须继续走兼容层，否则 subsequent 请求缺 Mcp-Method 会被判 -32020；
//   - 没有版本头、_meta 也没有版本 → 兼容层（旧客户端从不带这些头）；
//   - 版本头是未知版本 → 严格路径，交给它报 -32022。
//
// 兼容层与严格路径只共用工具实现（executeTool），信封各按各自规范构造：
// 旧版结果不带 resultType，tools/call 返回 content 数组 + 可选 structuredContent。

// 兼容层常量。
const (
	// HeaderSessionID 是旧版 Streamable HTTP 的协议级会话头。
	HeaderSessionID = "Mcp-Session-Id"

	// LegacyProtocolVersion 是兼容层默认宣告的版本（官方 SDK 目前的最新版本）。
	LegacyProtocolVersion = "2025-11-25"

	// MethodInitialize 是旧版握手方法。
	MethodInitialize = "initialize"
	// MethodNotificationsInitialized 是握手完成通知。
	MethodNotificationsInitialized = "notifications/initialized"
	// MethodPing 是保活方法。
	MethodPing = "ping"

	// legacySessionTTL 是会话有效期：过期后旧会话头按 404 处理，客户端重新握手即可。
	legacySessionTTL = time.Hour
)

// legacyProtocolVersions 是兼容层接受并可能回显的旧版本，按新到旧排列。
var legacyProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
	"2024-11-05",
}

// isLegacyVersion 报告版本号是否属于兼容层接受的旧版本。
func isLegacyVersion(v string) bool {
	for _, candidate := range legacyProtocolVersions {
		if v == candidate {
			return true
		}
	}
	return false
}

// isLegacyRequest 判断一次请求是否按兼容层处理。
func (h *Handler) isLegacyRequest(r *http.Request, req Request) bool {
	// 先看 body 声明的版本：声明本版协议的一律走严格路径。这样既保证
	// 新版客户端漏带请求头会拿到明确的 -32020，也保证"头与 body 版本不一致"
	// 仍按规范报 -32020，而不是被兼容层悄悄接住。
	bodyVersion := ""
	if len(req.Params) > 0 {
		var p struct {
			Meta map[string]any `json:"_meta"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			// params 结构异常：交给严格路径给出统一的 -32602。
			return false
		}
		if v, ok := p.Meta[MetaProtocolVersion].(string); ok {
			bodyVersion = v
		}
	}
	if bodyVersion == ProtocolVersion {
		return false
	}

	// 再看版本头：官方 SDK 在 initialize 之后会给每个请求补上 2025-11-25，
	// 这类请求仍属兼容层；未知版本交给严格路径报 -32022。
	if v := decodeSentinel(r.Header.Get(HeaderProtocolVersion)); v != "" {
		return isLegacyVersion(v)
	}

	// 没有任何版本信息：旧客户端从不带这些头。
	return true
}

// serveLegacy 按 2025-11-25 规范处理一次请求。
func (h *Handler) serveLegacy(w http.ResponseWriter, r *http.Request, req Request, info *TokenInfo) {
	// 通知（无 id）不返回响应体；旧版握手的 initialized 通知也走这里。
	notification := len(req.ID) == 0 || string(req.ID) == "null"

	// 会话头若存在，必须是本服务签发且未过期的。
	if sid := strings.TrimSpace(r.Header.Get(HeaderSessionID)); sid != "" && !h.sessionValid(sid) {
		writeJSON(w, http.StatusNotFound, &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code:    CodeInvalidRequest,
				Message: "会话不存在或已过期，请重新 initialize",
			},
		})
		return
	}

	switch req.Method {
	case MethodInitialize:
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		h.writeInitialize(w, req)
		return

	case MethodNotificationsInitialized, "notifications/cancelled":
		w.WriteHeader(http.StatusAccepted)
		return

	case MethodPing:
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeLegacyResult(w, req.ID, map[string]any{})
		return

	case MethodToolsList:
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeLegacyResult(w, req.ID, map[string]any{"tools": toolDefinitions()})
		return

	case MethodToolsCall:
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		h.writeLegacyToolCall(w, r, req, info)
		return

	default:
		if notification {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, http.StatusOK, &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error: &RPCError{
				Code: CodeMethodNotFound,
				Message: fmt.Sprintf("未知方法 %q；兼容层支持 %s、%s、%s、%s、%s",
					req.Method, MethodInitialize, MethodNotificationsInitialized,
					MethodPing, MethodToolsList, MethodToolsCall),
			},
		})
	}
}

// writeInitialize 写出 initialize 结果，并签发会话 ID。
func (h *Handler) writeInitialize(w http.ResponseWriter, req Request) {
	negotiated := LegacyProtocolVersion
	var params struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if len(req.Params) > 0 {
		_ = json.Unmarshal(req.Params, &params)
	}
	requested := strings.TrimSpace(params.ProtocolVersion)
	// 客户端请求的版本我们支持就原样回显（规范要求服务端只在"支持"时回显），
	// 否则回退到本服务支持的最高旧版本，由客户端自行决定是否继续。
	for _, v := range legacyProtocolVersions {
		if requested == v {
			negotiated = v
			break
		}
	}

	sid, err := h.newSession()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: CodeInternal, Message: "签发会话失败"},
		})
		return
	}

	name := h.Deps.ServerName
	if name == "" {
		name = "diting"
	}
	version := h.Deps.ServerVersion
	if version == "" {
		version = "0.4.0"
	}

	w.Header().Set(HeaderSessionID, sid)
	writeLegacyResult(w, req.ID, map[string]any{
		"protocolVersion": negotiated,
		"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
		"serverInfo":      ServerMeta(name, version),
		"instructions":    "谛听本地漏洞情报服务：可用 search_vulnerabilities 按软件名/版本/关键词检索，get_vulnerability 取详情。",
	})
}

// writeLegacyToolCall 处理旧版 tools/call。
//
// 旧版规范下工具执行失败要区分两层：协议错误（JSON-RPC error）与工具错误
// （result.isError=true），后者客户端会展示给模型看。
func (h *Handler) writeLegacyToolCall(w http.ResponseWriter, r *http.Request, req Request, info *TokenInfo) {
	name, args, err := toolCallParams(req.Params)
	if err != nil {
		writeJSON(w, http.StatusOK, &Response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &RPCError{Code: CodeInvalidParams, Message: err.Error()},
		})
		return
	}

	start := time.Now()
	res, rpcErr := executeTool(r.Context(), name, args, h.Deps)
	if rpcErr != nil {
		writeJSON(w, http.StatusOK, &Response{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
		return
	}

	h.audit(r.Context(), info, req, start)

	result := map[string]any{}
	text := res.Text
	if res.Payload != nil {
		raw, err := json.Marshal(res.Payload)
		if err != nil {
			writeJSON(w, http.StatusOK, &Response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &RPCError{Code: CodeInternal, Message: fmt.Sprintf("序列化结果失败：%v", err)},
			})
			return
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
	result["isError"] = res.IsError
	writeLegacyResult(w, req.ID, result)
}

// writeLegacyResult 写出旧版成功响应（HTTP 200，不带 resultType）。
func writeLegacyResult(w http.ResponseWriter, reqID json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, &Response{JSONRPC: "2.0", ID: reqID, Result: result})
}

// newSession 签发并登记一个会话 ID。
func (h *Handler) newSession() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	sid := base64.RawURLEncoding.EncodeToString(buf)

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = make(map[string]time.Time)
	}
	now := time.Now()
	// 顺带清理过期会话，避免长期运行后无界增长（会话量级与令牌数同阶，很小）。
	for id, exp := range h.sessions {
		if now.After(exp) {
			delete(h.sessions, id)
		}
	}
	h.sessions[sid] = now.Add(legacySessionTTL)
	return sid, nil
}

// sessionValid 判断会话 ID 是否有效。
func (h *Handler) sessionValid(sid string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	exp, ok := h.sessions[sid]
	if !ok {
		return false
	}
	return !time.Now().After(exp)
}
