package mcp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
)

const goodToken = "good-token"

// fakeVerifier 是测试用的令牌校验器。
type fakeVerifier struct{}

func (fakeVerifier) Verify(_ context.Context, token string) (*TokenInfo, error) {
	if token != goodToken {
		return nil, ErrInvalidToken
	}
	return &TokenInfo{ID: uuid.New(), Name: "测试令牌", CreatedBy: uuid.New()}, nil
}

// buildBody 构造一个合法的请求体。
func buildBody(t *testing.T, method string, extraParams map[string]any) []byte {
	t.Helper()
	params := map[string]any{
		"_meta": map[string]any{
			MetaProtocolVersion:    ProtocolVersion,
			MetaClientCapabilities: map[string]any{},
		},
	}
	for k, v := range extraParams {
		params[k] = v
	}
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		t.Fatalf("构造请求体失败：%v", err)
	}
	return body
}

// do 发起一次 MCP 请求。
func do(t *testing.T, h http.Handler, method, mcpMethod, mcpName string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	if mcpMethod != "" {
		req.Header.Set(HeaderMcpMethod, mcpMethod)
	}
	if mcpName != "" {
		req.Header.Set(HeaderMcpName, mcpName)
	}
	req.Header.Set("Authorization", "Bearer "+goodToken)
	// 规范要求每个 POST 都带协议版本头；用例可用 headers 覆盖它。
	req.Header.Set(HeaderProtocolVersion, ProtocolVersion)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// errorCode 解析响应体里的 JSON-RPC 错误码。
func errorCode(t *testing.T, rec *httptest.ResponseRecorder) int {
	t.Helper()
	var resp struct {
		Error *RPCError `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应体失败：%v（内容 %s）", err, rec.Body.String())
	}
	if resp.Error == nil {
		t.Fatalf("响应里没有 error 字段：%s", rec.Body.String())
	}
	return resp.Error.Code
}

func TestServeHTTP_MethodNotAllowed(t *testing.T) {
	h := NewHandler(testDeps())
	for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPut} {
		req := httptest.NewRequest(method, "/mcp", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s 期望 405，实际 %d", method, rec.Code)
		}
		if allow := rec.Header().Get("Allow"); !strings.Contains(allow, "POST") {
			t.Errorf("%s 的 Allow = %q，期望包含 POST", method, allow)
		}
	}
}

func TestServeHTTP_RequiresMcpMethodHeader(t *testing.T) {
	h := NewHandler(testDeps())
	rec := do(t, h, http.MethodPost, "", "", buildBody(t, MethodToolsList, nil), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
}

func TestServeHTTP_HeaderMismatch(t *testing.T) {
	h := NewHandler(testDeps())
	rec := do(t, h, http.MethodPost, MethodToolsCall, "", buildBody(t, MethodToolsList, nil), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
	if !strings.Contains(rec.Body.String(), HeaderMcpMethod) {
		t.Errorf("响应应指明出问题的头 %s：%s", HeaderMcpMethod, rec.Body.String())
	}
}

func TestServeHTTP_NameMismatchOnToolsCall(t *testing.T) {
	h := NewHandler(testDeps())
	body := buildBody(t, MethodToolsCall, map[string]any{
		"name":      ToolSearchVulnerabilities,
		"arguments": map[string]any{"software_name": "nginx"},
	})
	// Mcp-Name 缺失。
	rec := do(t, h, http.MethodPost, MethodToolsCall, "", body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}

	// Mcp-Name 与 body 不一致。
	rec = do(t, h, http.MethodPost, MethodToolsCall, ToolGetVulnerability, body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
}

func TestServeHTTP_ProtocolVersionMismatch(t *testing.T) {
	h := NewHandler(testDeps())
	// 头与 body 的版本对不上属 HeaderMismatch（-32020），不是「版本不支持」。
	rec := do(t, h, http.MethodPost, MethodToolsList, "", buildBody(t, MethodToolsList, nil),
		map[string]string{HeaderProtocolVersion: "2025-06-18"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
}

func TestServeHTTP_MissingProtocolVersionHeader(t *testing.T) {
	h := NewHandler(testDeps())
	// 空字符串会覆盖掉 do 里设置的默认值，等价于客户端没带这个头。
	rec := do(t, h, http.MethodPost, MethodToolsList, "", buildBody(t, MethodToolsList, nil),
		map[string]string{HeaderProtocolVersion: ""})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺协议版本头期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
	if !strings.Contains(rec.Body.String(), HeaderProtocolVersion) {
		t.Errorf("错误消息应点名缺失的头 %s：%s", HeaderProtocolVersion, rec.Body.String())
	}
}

func TestServeHTTP_MissingClientCapabilities(t *testing.T) {
	h := NewHandler(testDeps())
	body := buildBody(t, MethodToolsList, map[string]any{})
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("解析请求体失败：%v", err)
	}
	delete(payload["params"].(map[string]any)["_meta"].(map[string]any), MetaClientCapabilities)
	body, _ = json.Marshal(payload)

	rec := do(t, h, http.MethodPost, MethodToolsList, "", body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("缺客户端能力期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeInvalidParams {
		t.Errorf("错误码 = %d，期望 %d", code, CodeInvalidParams)
	}
	if !strings.Contains(rec.Body.String(), MetaClientCapabilities) {
		t.Errorf("错误消息应点名缺失字段 %s：%s", MetaClientCapabilities, rec.Body.String())
	}
}

func TestServeHTTP_ClientCapabilitiesMustBeObject(t *testing.T) {
	h := NewHandler(testDeps())
	body := buildBody(t, MethodToolsList, map[string]any{})
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("解析请求体失败：%v", err)
	}
	payload["params"].(map[string]any)["_meta"].(map[string]any)[MetaClientCapabilities] = "not-an-object"
	body, _ = json.Marshal(payload)

	rec := do(t, h, http.MethodPost, MethodToolsList, "", body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("能力非对象期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeInvalidParams {
		t.Errorf("错误码 = %d，期望 %d", code, CodeInvalidParams)
	}
}

func TestServeHTTP_UnsupportedProtocolVersion(t *testing.T) {
	h := NewHandler(testDeps())
	body := buildBody(t, MethodToolsList, map[string]any{})
	// 直接改 body 里的协议版本。
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("解析请求体失败：%v", err)
	}
	payload["params"].(map[string]any)["_meta"].(map[string]any)[MetaProtocolVersion] = "1999-01-01"
	body, _ = json.Marshal(payload)

	rec := do(t, h, http.MethodPost, MethodToolsList, "", body, nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeUnsupportedProtocol {
		t.Errorf("错误码 = %d，期望 %d", code, CodeUnsupportedProtocol)
	}
}

func TestServeHTTP_UnknownMethodReturns404(t *testing.T) {
	h := NewHandler(testDeps())
	rec := do(t, h, http.MethodPost, "foo/bar", "", buildBody(t, "foo/bar", nil), nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("期望 404，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeMethodNotFound {
		t.Errorf("错误码 = %d，期望 %d", code, CodeMethodNotFound)
	}
}

func TestServeHTTP_BadOrigin(t *testing.T) {
	deps := testDeps()
	deps.AllowedOrigins = []string{"http://localhost:9191"}
	h := NewHandler(deps)

	rec := do(t, h, http.MethodPost, MethodToolsList, "", buildBody(t, MethodToolsList, nil),
		map[string]string{"Origin": "http://evil.example"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("期望 403，实际 %d", rec.Code)
	}

	// 白名单内的 Origin 放行。
	rec = do(t, h, http.MethodPost, MethodToolsList, "", buildBody(t, MethodToolsList, nil),
		map[string]string{"Origin": "http://localhost:9191"})
	if rec.Code != http.StatusOK {
		t.Fatalf("白名单 Origin 期望 200，实际 %d", rec.Code)
	}
}

func TestServeHTTP_NotificationReturns202(t *testing.T) {
	h := NewHandler(testDeps())
	body := buildBody(t, MethodToolsList, nil)
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("解析请求体失败：%v", err)
	}
	delete(payload, "id")
	body, _ = json.Marshal(payload)

	rec := do(t, h, http.MethodPost, MethodToolsList, "", body, nil)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("期望 202，实际 %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("通知不应有响应体，实际 %s", rec.Body.String())
	}
}

func TestServeHTTP_BodyTooLarge(t *testing.T) {
	h := NewHandler(testDeps())
	body := append(buildBody(t, MethodToolsList, nil), make([]byte, MaxBodyBytes+10)...)
	rec := do(t, h, http.MethodPost, MethodToolsList, "", body, nil)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("期望 413，实际 %d", rec.Code)
	}
}

// TestServeHTTP_BodyTooLargeChunked 覆盖没有 Content-Length 的分块请求体。
func TestServeHTTP_BodyTooLargeChunked(t *testing.T) {
	h := NewHandler(testDeps())
	body := append(buildBody(t, MethodToolsList, nil), make([]byte, MaxBodyBytes+10)...)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set(HeaderMcpMethod, MethodToolsList)
	req.Header.Set("Authorization", "Bearer "+goodToken)
	// 抹掉 Content-Length，走流式读取路径。
	req.ContentLength = -1
	req.TransferEncoding = []string{"chunked"}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("期望 413，实际 %d", rec.Code)
	}
}

func TestServeHTTP_Unauthorized(t *testing.T) {
	h := NewHandler(testDeps())
	for _, header := range []string{"", "Bearer wrong-token", "Basic abc"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp",
			bytes.NewReader(buildBody(t, MethodToolsList, nil)))
		req.Header.Set(HeaderMcpMethod, MethodToolsList)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("Authorization=%q 期望 401，实际 %d", header, rec.Code)
		}
		wa := rec.Header().Get(HeaderWWWAuthenticate)
		if !strings.Contains(wa, `Bearer realm="diting"`) || !strings.Contains(wa, `error="invalid_token"`) {
			t.Errorf("WWW-Authenticate = %q，期望 Bearer realm 与 invalid_token", wa)
		}
		if strings.Contains(wa, "resource_metadata") {
			t.Errorf("WWW-Authenticate 不应包含 resource_metadata：%q", wa)
		}
	}
}

func TestServeHTTP_BadJSON(t *testing.T) {
	h := NewHandler(testDeps())
	rec := do(t, h, http.MethodPost, MethodToolsList, "", []byte("{不是 JSON"), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeParse {
		t.Errorf("错误码 = %d，期望 %d", code, CodeParse)
	}
}

func TestServeHTTP_DiscoverSucceeds(t *testing.T) {
	h := NewHandler(testDeps())
	rec := do(t, h, http.MethodPost, MethodDiscover, "", buildBody(t, MethodDiscover, nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d（%s）", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "resultType") {
		t.Errorf("响应缺少 resultType：%s", rec.Body.String())
	}
}

// TestServeHTTP_SentinelHeaderValue 验证哨兵形式的 Mcp-Method 头能被正确识别。
func TestServeHTTP_SentinelHeaderValue(t *testing.T) {
	h := NewHandler(testDeps())
	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(MethodToolsList)) + "?="
	rec := do(t, h, http.MethodPost, encoded, "", buildBody(t, MethodToolsList, nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("哨兵形式的头期望 200，实际 %d（%s）", rec.Code, rec.Body.String())
	}
}
