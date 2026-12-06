// 本文件是 MCP 服务运维接口（/api/v1/mcp/tools、/api/v1/mcp/tools/test）的测试。
//
// 测试自建 gin 引擎并注册路由（与生产路由一致地挂上 requireAuth 与
// mustChangePasswordGuard），server 是包内私有类型，测试与被测代码同包。
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// MCP 工具接口在测试里的路径。
const (
	mcpToolsTestPath = "/api/v1/mcp/tools"
	mcpToolTestPath  = "/api/v1/mcp/tools/test"
)

// mcpToolsEnv 是工具接口的测试环境。
type mcpToolsEnv struct {
	pool   *pgxpool.Pool
	server *server
	router *gin.Engine
	// cookie 是已登录会话的 Cookie 值。
	cookie string
}

// newMCPToolsEnv 建立测试环境：独立 schema、执行迁移、创建管理员与路由。
func newMCPToolsEnv(t *testing.T) *mcpToolsEnv {
	t.Helper()

	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(t.Context(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}

	cfg := &config.Config{
		BindAddr:            "127.0.0.1:0",
		PublicOrigin:        "http://localhost:9191",
		SessionCookieSecure: false,
		SessionTTL:          time.Hour,
	}

	settingsSvc := settings.New(pool, []byte(testEncKeyLocal))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}

	s := &server{
		deps: Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Settings: settingsSvc,
		},
		limiter: auth.NewLimiter(pool, settingsSvc),
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET(mcpToolsTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleListMCPTools)
	r.POST(mcpToolTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleTestMCPTool)

	env := &mcpToolsEnv{pool: pool, server: s, router: r}
	env.cookie = env.login(t)
	return env
}

// login 建立一个登录会话，返回会话 Cookie 值。
func (e *mcpToolsEnv) login(t *testing.T) string {
	t.Helper()

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// request 发起一次请求；body 为空字符串表示没有请求体。
func (e *mcpToolsEnv) request(t *testing.T, method, path, body string, withCookie bool) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if withCookie {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: e.cookie})
	}

	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// TestListMCPTools 工具清单应当列出唯一的内置工具，并带上参数 schema。
func TestListMCPTools(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodGet, mcpToolsTestPath, "", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp mcpToolListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.Items) != 1 {
		t.Fatalf("期望 1 个工具，实际 %d", len(resp.Items))
	}

	first := resp.Items[0]
	if first.Name != "search_vulnerabilities" {
		t.Fatalf("期望唯一工具 search_vulnerabilities，实际 %q", first.Name)
	}
	if first.Title == "" || first.Description == "" {
		t.Fatalf("工具缺少标题或说明：%+v", first)
	}
	if !first.ReadOnly {
		t.Fatal("内置工具都是只读的，read_only 应当为 true")
	}
	props, ok := first.InputSchema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("input_schema 缺少 properties：%v", first.InputSchema)
	}
	for _, want := range []string{"software_name", "version", "keyword"} {
		if _, ok := props[want]; !ok {
			t.Fatalf("input_schema 缺少 %s：%v", want, props)
		}
	}
	if len(props) != 3 {
		t.Errorf("入参个数 = %d，期望 3（软件名、版本、其他）", len(props))
	}
}

// TestListMCPToolsRequiresLogin 未登录时应当 401。
func TestListMCPToolsRequiresLogin(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodGet, mcpToolsTestPath, "", false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestTestMCPToolSearch 试调检索工具应当返回结构化结果。
func TestTestMCPToolSearch(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath,
		`{"name":"search_vulnerabilities","arguments":{"keyword":"nginx"}}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp mcpToolTestResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Name != "search_vulnerabilities" {
		t.Fatalf("响应工具名 = %q", resp.Name)
	}
	if !resp.OK || resp.IsError {
		t.Fatalf("期望调用成功：%+v", resp)
	}
	if resp.Text == "" {
		t.Fatal("响应缺少文本内容")
	}
	structured, ok := resp.Structured.(map[string]any)
	if !ok {
		t.Fatalf("结构化结果类型异常：%T", resp.Structured)
	}
	if _, ok := structured["items"]; !ok {
		t.Fatalf("结构化结果缺少 items：%v", structured)
	}
}

// TestTestMCPToolSearchNoMatch 查不到漏洞是正常结果：HTTP 200 且 is_error 为 false，
// 结构化结果里给出空条目与结论分类。
func TestTestMCPToolSearchNoMatch(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath,
		`{"name":"search_vulnerabilities","arguments":{"software_name":"不存在的软件xyz"}}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp mcpToolTestResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !resp.OK || resp.IsError {
		t.Fatalf("无命中不应是工具级失败：%+v", resp)
	}
	structured, ok := resp.Structured.(map[string]any)
	if !ok {
		t.Fatalf("结构化结果类型异常：%T", resp.Structured)
	}
	items, _ := structured["items"].([]any)
	if len(items) != 0 {
		t.Fatalf("条目数 = %d，期望 0", len(items))
	}
	if reason, _ := structured["reason"].(string); reason == "" {
		t.Error("无命中时应给出结论分类")
	}
}

// TestTestMCPToolRemovedGetVulnerability 已下线的 get_vulnerability 工具应当 400。
func TestTestMCPToolRemovedGetVulnerability(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath,
		`{"name":"get_vulnerability","arguments":{"id":"CVE-1999-0000"}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestTestMCPToolUnknownTool 未知工具应当 400。
func TestTestMCPToolUnknownTool(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath, `{"name":"no_such_tool"}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestTestMCPToolMissingName 缺少工具名应当 400。
func TestTestMCPToolMissingName(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath, `{"name":"  "}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestTestMCPToolInvalidParams 参数类型不对应当 400。
func TestTestMCPToolInvalidParams(t *testing.T) {
	env := newMCPToolsEnv(t)

	rr := env.request(t, http.MethodPost, mcpToolTestPath,
		`{"name":"search_vulnerabilities","arguments":{"page":"第一页"}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}
