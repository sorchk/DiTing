package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// legacyBody 构造一个旧版（≤2025-11-25）请求体：不带任何 _meta。
func legacyBody(t *testing.T, method string, params map[string]any) []byte {
	t.Helper()
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("构造请求体失败：%v", err)
	}
	return body
}

// legacyDo 发起一次旧版请求：只带 Authorization，不带任何 Mcp-* 头。
func legacyDo(t *testing.T, h http.Handler, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+goodToken)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// legacyResult 解析旧版响应里的 result。
func legacyResult(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp struct {
		Result map[string]any `json:"result"`
		Error  *RPCError      `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应体失败：%v（内容 %s）", err, rec.Body.String())
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	if resp.Result == nil {
		t.Fatalf("响应里没有 result：%s", rec.Body.String())
	}
	return resp.Result
}

// initializeLegacy 走一次 initialize 握手并返回会话 ID。
func initializeLegacy(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := legacyDo(t, h, legacyBody(t, MethodInitialize, map[string]any{
		"protocolVersion": LegacyProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-inspector", "version": "0.20.0"},
	}), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initialize 期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	sid := rec.Header().Get(HeaderSessionID)
	if sid == "" {
		t.Fatalf("initialize 响应缺少 %s 头", HeaderSessionID)
	}
	return sid
}

// TestServeHTTP_LegacyInitialize 验证旧版握手：回显版本、给出能力、签发会话。
func TestServeHTTP_LegacyInitialize(t *testing.T) {
	h := NewHandler(testDeps())
	rec := legacyDo(t, h, legacyBody(t, MethodInitialize, map[string]any{
		"protocolVersion": LegacyProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-inspector", "version": "0.20.0"},
	}), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if sid := rec.Header().Get(HeaderSessionID); sid == "" {
		t.Errorf("缺少 %s 头", HeaderSessionID)
	}
	result := legacyResult(t, rec)
	if result["protocolVersion"] != LegacyProtocolVersion {
		t.Errorf("protocolVersion = %v，期望 %s", result["protocolVersion"], LegacyProtocolVersion)
	}
	caps, ok := result["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities 不是对象：%v", result["capabilities"])
	}
	if _, ok := caps["tools"]; !ok {
		t.Errorf("capabilities 里缺少 tools：%v", caps)
	}
	info, ok := result["serverInfo"].(map[string]any)
	if !ok {
		t.Fatalf("serverInfo 不是对象：%v", result["serverInfo"])
	}
	if info["name"] != "diting" {
		t.Errorf("serverInfo.name = %v，期望 diting", info["name"])
	}
	// 旧版信封不带 resultType（那是 2026-07-28 才有）。
	if _, exists := result["resultType"]; exists {
		t.Errorf("旧版响应不应包含 resultType：%v", result)
	}
}

// TestServeHTTP_LegacyInitializeNegotiation 验证版本协商：
// 支持旧版本原样回显，不支持的版本回退到本服务支持的最高旧版本。
func TestServeHTTP_LegacyInitializeNegotiation(t *testing.T) {
	cases := []struct {
		requested string
		expected  string
	}{
		{"2025-06-18", "2025-06-18"},
		{"2024-11-05", "2024-11-05"},
		{"2099-01-01", LegacyProtocolVersion},
	}
	for _, tc := range cases {
		h := NewHandler(testDeps())
		rec := legacyDo(t, h, legacyBody(t, MethodInitialize, map[string]any{
			"protocolVersion": tc.requested,
			"capabilities":    map[string]any{},
		}), nil)
		result := legacyResult(t, rec)
		if result["protocolVersion"] != tc.expected {
			t.Errorf("请求 %s 时协商结果 = %v，期望 %s", tc.requested, result["protocolVersion"], tc.expected)
		}
	}
}

// TestServeHTTP_LegacyInitializedNotification 验证握手后的 initialized 通知返回 202。
func TestServeHTTP_LegacyInitializedNotification(t *testing.T) {
	h := NewHandler(testDeps())
	sid := initializeLegacy(t, h)

	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": MethodNotificationsInitialized})
	if err != nil {
		t.Fatalf("构造通知失败：%v", err)
	}
	rec := legacyDo(t, h, body, map[string]string{HeaderSessionID: sid})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("期望 202，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() != 0 {
		t.Errorf("通知不应有响应体，实际 %q", rec.Body.String())
	}
}

// TestServeHTTP_LegacyToolsList 验证旧版 tools/list 的信封（无 resultType）。
func TestServeHTTP_LegacyToolsList(t *testing.T) {
	h := NewHandler(testDeps())
	sid := initializeLegacy(t, h)

	rec := legacyDo(t, h, legacyBody(t, MethodToolsList, nil), map[string]string{HeaderSessionID: sid})
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	result := legacyResult(t, rec)
	tools, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("tools 不是数组：%v", result["tools"])
	}
	if len(tools) != 1 {
		t.Errorf("工具数 = %d，期望 1", len(tools))
	}
	if _, exists := result["resultType"]; exists {
		t.Errorf("旧版响应不应包含 resultType")
	}
}

// TestServeHTTP_LegacyToolsCall 验证旧版 tools/call 全链路与审计。
func TestServeHTTP_LegacyToolsCall(t *testing.T) {
	deps := newSearchDeps(t)
	sink := &fakeAuditSink{}
	deps.Audit = sink
	h := NewHandler(deps)
	sid := initializeLegacy(t, h)

	rec := legacyDo(t, h, legacyBody(t, MethodToolsCall, map[string]any{
		"name":      ToolSearchVulnerabilities,
		"arguments": map[string]any{"software_name": "nginx", "version": "1.5"},
	}), map[string]string{HeaderSessionID: sid})
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	result := legacyResult(t, rec)
	if result["isError"] == true {
		t.Errorf("不应是工具错误：%v", result)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("content 不合法：%v", result["content"])
	}
	first, _ := content[0].(map[string]any)
	if first["type"] != "text" {
		t.Errorf("content[0].type = %v，期望 text", first["type"])
	}
	if text, _ := first["text"].(string); !strings.Contains(text, "CVE-2024-0001") {
		t.Errorf("文本内容未包含命中的漏洞：%v", first["text"])
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent 不是对象：%v", result["structuredContent"])
	}
	if total, _ := structured["total"].(float64); total != 1 {
		t.Errorf("structuredContent.total = %v，期望 1", structured["total"])
	}

	events := sink.events()
	if len(events) != 1 {
		t.Fatalf("审计事件数 = %d，期望 1", len(events))
	}
	if events[0].Action != "mcp.tool_call" {
		t.Errorf("审计动作 = %q，期望 mcp.tool_call", events[0].Action)
	}
	if !strings.Contains(events[0].Detail, ToolSearchVulnerabilities) {
		t.Errorf("审计明细未记录工具名：%q", events[0].Detail)
	}
}

// TestServeHTTP_LegacyToolsCallNoMatch 验证旧版下"查不到漏洞"是正常结果：
// 返回空结果并说明原因，而不是协议错误或工具错误。
func TestServeHTTP_LegacyToolsCallNoMatch(t *testing.T) {
	deps := newSearchDeps(t)
	h := NewHandler(deps)
	sid := initializeLegacy(t, h)

	rec := legacyDo(t, h, legacyBody(t, MethodToolsCall, map[string]any{
		"name":      ToolSearchVulnerabilities,
		"arguments": map[string]any{"software_name": "不存在的软件xyz"},
	}), map[string]string{HeaderSessionID: sid})
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	result := legacyResult(t, rec)
	if result["isError"] == true {
		t.Errorf("查不到漏洞不应是工具错误：%v", result)
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent 不是对象：%v", result["structuredContent"])
	}
	items, _ := structured["items"].([]any)
	if len(items) != 0 {
		t.Errorf("条目数 = %d，期望 0", len(items))
	}
	if reason, _ := structured["reason"].(string); reason == "" {
		t.Error("无命中时应给出结论分类")
	}
}

// TestServeHTTP_LegacyUnknownToolAndMethod 验证旧版下的协议错误码。
func TestServeHTTP_LegacyUnknownToolAndMethod(t *testing.T) {
	h := NewHandler(testDeps())

	rec := legacyDo(t, h, legacyBody(t, MethodToolsCall, map[string]any{
		"name":      "not_a_tool",
		"arguments": map[string]any{},
	}), nil)
	if rec.Code != http.StatusOK {
		t.Errorf("旧版协议错误仍返回 200，实际 %d", rec.Code)
	}
	if code := errorCode(t, rec); code != CodeInvalidParams {
		t.Errorf("未知工具的错误码 = %d，期望 %d", code, CodeInvalidParams)
	}

	rec = legacyDo(t, h, legacyBody(t, "resources/list", nil), nil)
	if code := errorCode(t, rec); code != CodeMethodNotFound {
		t.Errorf("未知方法的错误码 = %d，期望 %d", code, CodeMethodNotFound)
	}
}

// TestServeHTTP_LegacyPing 验证 ping。
func TestServeHTTP_LegacyPing(t *testing.T) {
	h := NewHandler(testDeps())
	rec := legacyDo(t, h, legacyBody(t, MethodPing, nil), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", rec.Code)
	}
	if result := legacyResult(t, rec); len(result) != 0 {
		t.Errorf("ping 结果应为空对象，实际 %v", result)
	}
}

// TestServeHTTP_LegacyUnknownSession 验证过期/伪造的会话头返回 404。
func TestServeHTTP_LegacyUnknownSession(t *testing.T) {
	h := NewHandler(testDeps())
	rec := legacyDo(t, h, legacyBody(t, MethodToolsList, nil),
		map[string]string{HeaderSessionID: "not-a-real-session"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("期望 404，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if code := errorCode(t, rec); code != CodeInvalidRequest {
		t.Errorf("错误码 = %d，期望 %d", code, CodeInvalidRequest)
	}
}

// TestServeHTTP_LegacyRequiresToken 验证兼容层同样要求 Bearer 令牌。
func TestServeHTTP_LegacyRequiresToken(t *testing.T) {
	h := NewHandler(testDeps())
	req := httptest.NewRequest(http.MethodPost, "/mcp",
		bytes.NewReader(legacyBody(t, MethodInitialize, map[string]any{"protocolVersion": LegacyProtocolVersion})))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", rec.Code)
	}
	if rec.Header().Get(HeaderWWWAuthenticate) == "" {
		t.Errorf("缺少 %s 头", HeaderWWWAuthenticate)
	}
}

// TestServeHTTP_StrictPathNotDowngraded 验证新版客户端漏带请求头时不会被静默降级。
func TestServeHTTP_StrictPathNotDowngraded(t *testing.T) {
	h := NewHandler(testDeps())
	// body 声明 2026-07-28，但不带任何 Mcp-* 头：必须报 -32020，而不是走兼容层。
	rec := legacyDo(t, h, buildBody(t, MethodToolsList, nil), nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if code := errorCode(t, rec); code != CodeHeaderMismatch {
		t.Errorf("错误码 = %d，期望 %d", code, CodeHeaderMismatch)
	}
}

// fakeAuditSink 记录审计事件。
type fakeAuditSink struct {
	mu  sync.Mutex
	got []AuditEvent
}

func (f *fakeAuditSink) Write(_ context.Context, ev AuditEvent) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, ev)
	return nil
}

func (f *fakeAuditSink) events() []AuditEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]AuditEvent, len(f.got))
	copy(out, f.got)
	return out
}

// TestServeHTTP_LegacyVersionHeaderStaysLegacy 覆盖官方 SDK 的真实行为：
// initialize 之后它会给每个请求补上 2025-11-25 版本头，但不发 Mcp-Method，
// 这类请求必须继续走兼容层，而不是被判 -32020。
func TestServeHTTP_LegacyVersionHeaderStaysLegacy(t *testing.T) {
	h := NewHandler(testDeps())
	sid := initializeLegacy(t, h)

	rec := legacyDo(t, h, legacyBody(t, MethodToolsList, nil), map[string]string{
		HeaderProtocolVersion: LegacyProtocolVersion,
		HeaderSessionID:       sid,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	tools, ok := legacyResult(t, rec)["tools"].([]any)
	if !ok || len(tools) != 1 {
		t.Fatalf("工具清单 = %v，期望 1 个", legacyResult(t, rec)["tools"])
	}
}

// TestServeHTTP_UnknownVersionNotDowngraded 保证未知版本仍按严格路径报 -32022，
// 不会因为"没有 Mcp-Method 头"就被兼容层当成旧客户端接住。
func TestServeHTTP_UnknownVersionNotDowngraded(t *testing.T) {
	h := NewHandler(testDeps())
	const future = "2099-01-01"
	body := legacyBody(t, MethodToolsList, map[string]any{
		"_meta": map[string]any{
			MetaProtocolVersion:    future,
			MetaClientCapabilities: map[string]any{},
		},
	})
	rec := legacyDo(t, h, body, map[string]string{
		HeaderProtocolVersion: future,
		HeaderMcpMethod:       MethodToolsList,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rec.Code, rec.Body.String())
	}
	if code := errorCode(t, rec); code != CodeUnsupportedProtocol {
		t.Errorf("错误码 = %d，期望 %d（-32022）", code, CodeUnsupportedProtocol)
	}
}
