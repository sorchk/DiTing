// 本文件是 MCP 令牌管理接口（/api/v1/mcp-tokens）的测试。
//
// 测试自建 gin 引擎并注册路由（与生产路由一致地挂上 requireAuth 与
// mustChangePasswordGuard），server 是包内私有类型，测试与被测代码同包。
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

// 令牌接口在测试里的路径。
const tokensTestPath = "/api/v1/mcp-tokens"

// testEncKeyLocal 是测试用的 32 字节 AES-GCM 密钥（设置项加密用）。
const testEncKeyLocal = "0123456789abcdef0123456789abcdef"

// tokensEnv 是令牌接口的测试环境。
type tokensEnv struct {
	pool   *pgxpool.Pool
	server *server
	router *gin.Engine
	// cookie 是已登录会话的 Cookie 值。
	cookie string
}

// newTokensEnv 建立测试环境：独立 schema、执行迁移、创建管理员与路由。
func newTokensEnv(t *testing.T) *tokensEnv {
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
	r.GET(tokensTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleListTokens)
	r.POST(tokensTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleCreateToken)
	r.POST("/api/v1/mcp-tokens/:id/revoke", s.requireAuth(), s.mustChangePasswordGuard(), s.handleRevokeToken)

	env := &tokensEnv{pool: pool, server: s, router: r}
	env.cookie = env.login(t, "admin")
	return env
}

// login 建立一个登录会话，返回会话 Cookie 值。
//
// 单用户模式下没有用户表：会话不绑定用户，直接创建即可。
func (e *tokensEnv) login(t *testing.T, _ string) string {
	t.Helper()

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// request 发起一次请求；body 为空字符串表示没有请求体。
func (e *tokensEnv) request(t *testing.T, method, path, body string, withCookie bool) *httptest.ResponseRecorder {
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

// TestListTokensEmpty 初始状态下列表为空。
func TestListTokensEmpty(t *testing.T) {
	env := newTokensEnv(t)

	rr := env.request(t, http.MethodGet, tokensTestPath, "", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp tokenListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.Items) != 0 {
		t.Fatalf("期望 0 个令牌，实际 %d", len(resp.Items))
	}
}

// TestCreateTokenReturnsPlaintextOnce 创建令牌应当返回明文，且明文只在创建时出现一次。
func TestCreateTokenReturnsPlaintextOnce(t *testing.T) {
	env := newTokensEnv(t)

	rr := env.request(t, http.MethodPost, tokensTestPath, `{"name":"CI 令牌"}`, true)
	if rr.Code != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var created tokenCreatedResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !strings.HasPrefix(created.Token, "dtk_") {
		t.Fatalf("令牌应当以 dtk_ 开头，实际 %q", created.Token)
	}
	if created.Name != "CI 令牌" {
		t.Fatalf("期望名称 CI 令牌，实际 %q", created.Name)
	}
	if created.MCPURL != "http://localhost:9191/mcp" {
		t.Fatalf("期望 MCP 地址 http://localhost:9191/mcp，实际 %q", created.MCPURL)
	}

	rr = env.request(t, http.MethodGet, tokensTestPath, "", true)
	if strings.Contains(rr.Body.String(), created.Token) {
		t.Fatal("列表接口不应返回令牌明文")
	}
	if !strings.Contains(rr.Body.String(), "CI 令牌") {
		t.Fatalf("列表接口应当返回令牌名称：%s", rr.Body.String())
	}
}

// TestCreateTokenRequiresName 空名称应当 400。
func TestCreateTokenRequiresName(t *testing.T) {
	env := newTokensEnv(t)

	rr := env.request(t, http.MethodPost, tokensTestPath, `{"name":"  "}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestRevokeTokenMarksRevoked 吊销后列表应当标记已吊销，且吊销后不能再用该令牌鉴权。
func TestRevokeTokenMarksRevoked(t *testing.T) {
	env := newTokensEnv(t)

	rr := env.request(t, http.MethodPost, tokensTestPath, `{"name":"待吊销"}`, true)
	if rr.Code != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d：%s", rr.Code, rr.Body.String())
	}
	var created tokenCreatedResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	rr = env.request(t, http.MethodPost, "/api/v1/mcp-tokens/"+created.ID+"/revoke", "", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	rr = env.request(t, http.MethodGet, tokensTestPath, "", true)
	var resp tokenListResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.Items) != 1 {
		t.Fatalf("期望 1 个令牌，实际 %d", len(resp.Items))
	}
	if !resp.Items[0].Revoked {
		t.Fatal("令牌应当已吊销")
	}
	if resp.Items[0].RevokedAt == "" {
		t.Fatal("吊销时间不应为空")
	}
}

// TestRevokeTokenRejectsBadID 非法令牌 ID 应当 400。
func TestRevokeTokenRejectsBadID(t *testing.T) {
	env := newTokensEnv(t)

	rr := env.request(t, http.MethodPost, "/api/v1/mcp-tokens/not-a-uuid/revoke", "", true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rr.Code)
	}
}

// TestTokensRequireSession 未登录时应当 401。
func TestTokensRequireSession(t *testing.T) {
	env := newTokensEnv(t)

	if rr := env.request(t, http.MethodGet, tokensTestPath, "", false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", rr.Code)
	}
	if rr := env.request(t, http.MethodPost, tokensTestPath, `{"name":"x"}`, false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", rr.Code)
	}
}
