package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/api"
	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

const (
	testSetupToken = "test-setup-token"
	testOrigin     = "http://localhost:9191"
	testAdminPass  = "admin-password"
	testUserPass   = "user-password"
)

// env 是 API 测试的运行环境：隔离的测试 schema + 配置 + 路由。
type env struct {
	pool   *pgxpool.Pool
	cfg    *config.Config
	router *gin.Engine
}

// testsupportPool 建立隔离的测试库（独立 schema）并执行迁移。
func testsupportPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(t.Context(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// testCfg 返回测试用配置。
func testCfg() *config.Config {
	return &config.Config{
		BindAddr:            "127.0.0.1:0",
		PublicOrigin:        testOrigin,
		SessionCookieSecure: false,
		SessionTTL:          time.Hour,
		SetupToken:          testSetupToken,
	}
}

// newEnv 建立测试环境：独立 schema、执行迁移、装配路由。
func newEnv(t *testing.T) *env {
	t.Helper()

	pool := testsupportPool(t)
	cfg := testCfg()

	gin.SetMode(gin.TestMode)
	return &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:    audit.New(pool),
		}),
	}
}

// requestOpt 用于定制单次请求。
type requestOpt func(*http.Request)

// withCookie 带上会话 Cookie。
func withCookie(token string) requestOpt {
	return func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "diting_session", Value: token})
	}
}

// withoutCSRF 去掉 CSRF 自定义头。
func withoutCSRF() requestOpt {
	return func(r *http.Request) { r.Header.Del("X-DiTing-Request") }
}

// withOrigin 覆盖 Origin 头。
func withOrigin(origin string) requestOpt {
	return func(r *http.Request) { r.Header.Set("Origin", origin) }
}

// withoutOrigin 去掉 Origin 与 Referer。
func withoutOrigin() requestOpt {
	return func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Del("Referer")
	}
}

// do 发起一次请求，默认带上合规的 CSRF 头。
func (e *env) do(t *testing.T, method, path string, body any, opts ...requestOpt) *httptest.ResponseRecorder {
	t.Helper()

	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatalf("序列化请求体失败：%v", err)
		}
	}

	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DiTing-Request", "1")
	req.Header.Set("Origin", e.cfg.PublicOrigin)
	for _, opt := range opts {
		opt(req)
	}

	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// decodeJSON 解析响应体。
func decodeJSON(t *testing.T, rr *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.Unmarshal(rr.Body.Bytes(), target); err != nil {
		t.Fatalf("解析响应体失败：%v（响应体：%s）", err, rr.Body.String())
	}
}

// errorCode 从统一错误体里取错误码。
func errorCode(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeJSON(t, rr, &body)
	return body.Error.Code
}

// setupAdmin 完成初始化，创建首个 admin，并返回其会话 Cookie。
func (e *env) setupAdmin(t *testing.T) string {
	t.Helper()
	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"display_name":    "管理员",
		"bootstrap_token": testSetupToken,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	return e.login(t, "admin", testAdminPass)
}

// login 登录并返回会话 Cookie 值。
func (e *env) login(t *testing.T, username, password string) string {
	t.Helper()
	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": username,
		"password": password,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("登录失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == "diting_session" {
			if !c.HttpOnly {
				t.Error("会话 Cookie 应为 HttpOnly")
			}
			if c.Path != "/" {
				t.Errorf("会话 Cookie Path = %q，期望 /", c.Path)
			}
			if c.SameSite != http.SameSiteLaxMode {
				t.Errorf("会话 Cookie SameSite = %v，期望 Lax", c.SameSite)
			}
			return c.Value
		}
	}
	t.Fatal("登录响应里没有 diting_session Cookie")
	return ""
}

// createUser 以 admin 身份创建用户，返回用户 ID。
func (e *env) createUser(t *testing.T, adminCookie, username, password, role string) string {
	t.Helper()
	rr := e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": username,
		"password": password,
		"role":     role,
	}, withCookie(adminCookie))
	if rr.Code != http.StatusCreated {
		t.Fatalf("创建用户失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID string `json:"id"`
	}
	decodeJSON(t, rr, &created)
	return created.ID
}

// TestSetupAndLoginFlow 覆盖初始化 → 登录 → 读取资料 → 登出的完整链路。
func TestSetupAndLoginFlow(t *testing.T) {
	e := newEnv(t)

	// 缺初始化令牌 → 403。
	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺初始化令牌应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "invalid_setup_token" {
		t.Errorf("错误码 = %q，期望 invalid_setup_token", code)
	}

	// 初始化令牌错误 → 403。
	rr = e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	}, func(r *http.Request) { r.Header.Set("X-Setup-Token", "wrong") })
	if rr.Code != http.StatusForbidden {
		t.Fatalf("初始化令牌错误应返回 403，实际 HTTP %d", rr.Code)
	}

	// 正确的初始化令牌 → 201，且创建的是 admin。
	rr = e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"display_name":    "管理员",
		"email":           "admin@example.com",
		"bootstrap_token": testSetupToken,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化应返回 201，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var created struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	decodeJSON(t, rr, &created)
	if created.Username != "admin" || created.Role != "admin" {
		t.Errorf("创建的用户 = %+v，期望 username=admin role=admin", created)
	}

	// 密码正确 → 200 + Set-Cookie。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("登录应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var cookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == "diting_session" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("登录响应缺少 diting_session Cookie")
	}
	if !cookie.HttpOnly {
		t.Error("会话 Cookie 应为 HttpOnly")
	}
	if cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("会话 Cookie SameSite = %v，期望 Lax", cookie.SameSite)
	}
	if cookie.Path != "/" {
		t.Errorf("会话 Cookie Path = %q，期望 /", cookie.Path)
	}
	if cookie.MaxAge != int(e.cfg.SessionTTL.Seconds()) {
		t.Errorf("会话 Cookie MaxAge = %d，期望 %d", cookie.MaxAge, int(e.cfg.SessionTTL.Seconds()))
	}

	// 带 Cookie 读取资料 → 200，字段齐全。
	rr = e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(cookie.Value))
	if rr.Code != http.StatusOK {
		t.Fatalf("读取资料应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var me map[string]any
	decodeJSON(t, rr, &me)
	for _, key := range []string{"id", "username", "display_name", "email", "role", "must_change_password", "otp_enabled"} {
		if _, ok := me[key]; !ok {
			t.Errorf("响应缺少字段 %q：%s", key, rr.Body.String())
		}
	}
	if me["username"] != "admin" {
		t.Errorf("username = %v，期望 admin", me["username"])
	}

	// 登出 → 之后读取资料 → 401。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/logout", nil, withCookie(cookie.Value))
	if rr.Code != http.StatusOK {
		t.Fatalf("登出应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	rr = e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(cookie.Value))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("登出后读取资料应返回 401，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestSetupOnlyOnce 断言初始化只能做一次。
func TestSetupOnlyOnce(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin2",
		"password":        testAdminPass,
		"bootstrap_token": testSetupToken,
	})
	if rr.Code != http.StatusConflict {
		t.Fatalf("重复初始化应返回 409，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "setup_already_completed" {
		t.Errorf("错误码 = %q，期望 setup_already_completed", code)
	}
}

// TestSetupTokenNotConfigured 断言服务端未配置初始化令牌时拒绝初始化。
func TestSetupTokenNotConfigured(t *testing.T) {
	e := newEnv(t)
	e.cfg.SetupToken = ""

	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("未配置初始化令牌应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "setup_token_not_configured" {
		t.Errorf("错误码 = %q，期望 setup_token_not_configured", code)
	}
}

// TestSetupAcceptsBootstrapTokenFromSettings 断言 SETUP_TOKEN 未配置时，
// /setup 接受系统设置里保存的初始化令牌（serv 首启生成、diting setup-token 打印的那个）。
func TestSetupAcceptsBootstrapTokenFromSettings(t *testing.T) {
	pool := testsupportPool(t)
	cfg := testCfg()
	cfg.SetupToken = ""
	stored := "stored-bootstrap-token"

	gin.SetMode(gin.TestMode)
	e := &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:           pool,
			Cfg:            cfg,
			Sessions:       auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:          audit.New(pool),
			BootstrapToken: func(ctx context.Context) string { return stored },
		}),
	}

	// 令牌不匹配：拒绝，且错误码是「无效令牌」而不是「未配置令牌」。
	wrong := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"bootstrap_token": "wrong-token",
	})
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("错误令牌应返回 403，实际 HTTP %d（%s）", wrong.Code, wrong.Body.String())
	}
	if code := errorCode(t, wrong); code != "invalid_setup_token" {
		t.Errorf("错误码 = %q，期望 invalid_setup_token", code)
	}

	// 令牌正确：初始化成功。
	ok := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"bootstrap_token": stored,
	})
	if ok.Code != http.StatusCreated {
		t.Fatalf("库内令牌应通过初始化，实际 HTTP %d（%s）", ok.Code, ok.Body.String())
	}
}

// TestSetupEnvTokenWinsOverStored 断言 SETUP_TOKEN 配置时以环境变量为准。
func TestSetupEnvTokenWinsOverStored(t *testing.T) {
	pool := testsupportPool(t)
	cfg := testCfg()
	cfg.SetupToken = testSetupToken

	gin.SetMode(gin.TestMode)
	e := &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:           pool,
			Cfg:            cfg,
			Sessions:       auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:          audit.New(pool),
			BootstrapToken: func(ctx context.Context) string { return "stored-but-not-authoritative" },
		}),
	}

	if rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"bootstrap_token": "stored-but-not-authoritative",
	}); rr.Code != http.StatusForbidden {
		t.Fatalf("SETUP_TOKEN 配置时库内令牌不应生效，实际 HTTP %d（%s）", rr.Code, rr.Body.String())
	}

	if rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"username":        "admin",
		"password":        testAdminPass,
		"bootstrap_token": testSetupToken,
	}); rr.Code != http.StatusCreated {
		t.Fatalf("环境变量令牌应通过初始化，实际 HTTP %d（%s）", rr.Code, rr.Body.String())
	}
}

// TestLoginFailureUniformResponse 断言「用户不存在」与「密码错误」返回完全相同的响应。
func TestLoginFailureUniformResponse(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	unknown := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "no-such-user",
		"password": "whatever",
	})
	wrong := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": "wrong-password",
	})

	if unknown.Code != http.StatusUnauthorized {
		t.Errorf("用户不存在应返回 401，实际 HTTP %d", unknown.Code)
	}
	if wrong.Code != http.StatusUnauthorized {
		t.Errorf("密码错误应返回 401，实际 HTTP %d", wrong.Code)
	}
	if unknown.Code != wrong.Code {
		t.Errorf("两种失败的状态码不同：%d vs %d", unknown.Code, wrong.Code)
	}
	if unknown.Body.String() != wrong.Body.String() {
		t.Errorf("两种失败的响应体不同：%s vs %s", unknown.Body.String(), wrong.Body.String())
	}
	if code := errorCode(t, unknown); code != "invalid_credentials" {
		t.Errorf("错误码 = %q，期望 invalid_credentials", code)
	}
}

// TestLoginRateLimitLocks 断言账号连续 5 次失败后被锁定，正确密码也无法登录。
func TestLoginRateLimitLocks(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	for i := 1; i <= 5; i++ {
		rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"username": "admin",
			"password": "wrong-password",
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误密码应返回 401，实际 HTTP %d（响应体 %s）", i, rr.Code, rr.Body.String())
		}
	}

	// 第 6 次即使密码正确也应被拒绝。
	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusTooManyRequests && rr.Code != http.StatusLocked {
		t.Fatalf("账号锁定后应返回 429/423，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "account_locked" {
		t.Errorf("错误码 = %q，期望 account_locked", code)
	}
}

// TestIPRateLimitBlocks 断言同一 IP 一小时内失败 20 次后被拒绝。
func TestIPRateLimitBlocks(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	for i := 0; i < auth.MaxIPFailuresPerHour; i++ {
		rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
			"username": "ghost-user",
			"password": "wrong-password",
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应返回 401，实际 HTTP %d", i+1, rr.Code)
		}
	}

	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("IP 维度超限应返回 429，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "ip_rate_limited" {
		t.Errorf("错误码 = %q，期望 ip_rate_limited", code)
	}
}

// TestAdminOnlyForUsersAPI 断言普通用户访问用户管理接口返回 403。
func TestAdminOnlyForUsersAPI(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	e.createUser(t, adminCookie, "bob", testUserPass, "user")

	bobCookie := e.login(t, "bob", testUserPass)

	cases := []struct {
		name   string
		method string
		path   string
		body   any
	}{
		{"列出用户", http.MethodGet, "/api/v1/users", nil},
		{"创建用户", http.MethodPost, "/api/v1/users", map[string]any{"username": "eve", "password": testUserPass}},
		{"修改用户", http.MethodPatch, "/api/v1/users/00000000-0000-0000-0000-000000000001", map[string]any{"role": "admin"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := e.do(t, tc.method, tc.path, tc.body, withCookie(bobCookie))
			if rr.Code != http.StatusForbidden {
				t.Fatalf("普通用户访问 %s 应返回 403，实际 HTTP %d（响应体 %s）", tc.path, rr.Code, rr.Body.String())
			}
		})
	}
}

// TestCSRFHeaderRequired 断言写操作缺少自定义头或来源不匹配时返回 403。
func TestCSRFHeaderRequired(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)

	// 缺自定义头 → 403。
	rr := e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "carol",
		"password": testUserPass,
	}, withCookie(adminCookie), withoutCSRF())
	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺 X-DiTing-Request 应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "csrf_failed" {
		t.Errorf("错误码 = %q，期望 csrf_failed", code)
	}

	// 来源不匹配 → 403。
	rr = e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "carol",
		"password": testUserPass,
	}, withCookie(adminCookie), withOrigin("http://evil.example.com"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("Origin 不匹配应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	// 缺 Origin/Referer → 403。
	rr = e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "carol",
		"password": testUserPass,
	}, withCookie(adminCookie), withoutOrigin())
	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺 Origin/Referer 应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	// 头与来源都正确 → 201。
	rr = e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "carol",
		"password": testUserPass,
	}, withCookie(adminCookie))
	if rr.Code != http.StatusCreated {
		t.Fatalf("合规请求应返回 201，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestUsersValidation 断言用户创建与修改的参数校验。
func TestUsersValidation(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)

	cases := []struct {
		name string
		body map[string]any
		want int
		code string
	}{
		{"密码太短", map[string]any{"username": "u1", "password": "short"}, http.StatusBadRequest, "weak_password"},
		{"角色非法", map[string]any{"username": "u2", "password": testUserPass, "role": "root"}, http.StatusBadRequest, "invalid_role"},
		{"用户名为空", map[string]any{"username": "", "password": testUserPass}, http.StatusBadRequest, "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rr := e.do(t, http.MethodPost, "/api/v1/users", tc.body, withCookie(adminCookie))
			if rr.Code != tc.want {
				t.Fatalf("HTTP = %d，期望 %d（响应体 %s）", rr.Code, tc.want, rr.Body.String())
			}
			if code := errorCode(t, rr); code != tc.code {
				t.Errorf("错误码 = %q，期望 %q", code, tc.code)
			}
		})
	}

	// 用户名重复 → 409。
	e.createUser(t, adminCookie, "dup", testUserPass, "user")
	rr := e.do(t, http.MethodPost, "/api/v1/users", map[string]any{
		"username": "dup",
		"password": testUserPass,
	}, withCookie(adminCookie))
	if rr.Code != http.StatusConflict {
		t.Fatalf("重复用户名应返回 409，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestDisableUserRevokesSessions 断言禁用用户时撤销其全部会话。
func TestDisableUserRevokesSessions(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	daveID := e.createUser(t, adminCookie, "dave", testUserPass, "user")

	daveCookie := e.login(t, "dave", testUserPass)
	rr := e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(daveCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("禁用前读取资料应返回 200，实际 HTTP %d", rr.Code)
	}

	rr = e.do(t, http.MethodPatch, "/api/v1/users/"+daveID, map[string]any{
		"is_active": false,
	}, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("禁用用户应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	rr = e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(daveCookie))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("禁用后原会话应失效（401），实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestUpdateUserFields 断言管理员可改显示名、邮箱与角色。
func TestUpdateUserFields(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	erinID := e.createUser(t, adminCookie, "erin", testUserPass, "user")

	rr := e.do(t, http.MethodPatch, "/api/v1/users/"+erinID, map[string]any{
		"display_name": "爱琳",
		"email":        "erin@example.com",
		"role":         "admin",
	}, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("修改用户应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var updated struct {
		DisplayName string `json:"display_name"`
		Email       string `json:"email"`
		Role        string `json:"role"`
	}
	decodeJSON(t, rr, &updated)
	if updated.DisplayName != "爱琳" || updated.Email != "erin@example.com" || updated.Role != "admin" {
		t.Errorf("修改后的用户 = %+v", updated)
	}

	// 角色非法 → 400。
	rr = e.do(t, http.MethodPatch, "/api/v1/users/"+erinID, map[string]any{
		"role": "root",
	}, withCookie(adminCookie))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("非法角色应返回 400，实际 HTTP %d", rr.Code)
	}

	// 不存在的用户 → 404。
	rr = e.do(t, http.MethodPatch, "/api/v1/users/00000000-0000-0000-0000-000000000009", map[string]any{
		"display_name": "x",
	}, withCookie(adminCookie))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("修改不存在的用户应返回 404，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestMustChangePasswordRestrictsEndpoints 断言必须改密的会话只能访问 me 与 logout。
func TestMustChangePasswordRestrictsEndpoints(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	frankID := e.createUser(t, adminCookie, "frank", testUserPass, "user")

	// 直接把用户置为「必须改密」。
	if _, err := e.pool.Exec(t.Context(),
		`UPDATE users SET must_change_password = TRUE WHERE id = $1`, frankID); err != nil {
		t.Fatalf("更新用户失败：%v", err)
	}

	frankCookie := e.login(t, "frank", testUserPass)

	rr := e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(frankCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("必须改密时读取资料应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	rr = e.do(t, http.MethodGet, "/api/v1/users", nil, withCookie(frankCookie))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("必须改密时访问用户列表应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "password_change_required" {
		t.Errorf("错误码 = %q，期望 password_change_required", code)
	}

	// 登出仍然允许。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/logout", nil, withCookie(frankCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("必须改密时登出应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestAuditRecordsWritten 断言登录与用户创建写入了对应的审计记录。
func TestAuditRecordsWritten(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	e.createUser(t, adminCookie, "gina", testUserPass, "user")

	// 一次失败登录。
	e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": "wrong-password",
	})

	var action string
	var detail []byte
	var detailType string
	if err := e.pool.QueryRow(t.Context(),
		`SELECT action, detail, jsonb_typeof(detail) FROM audit_logs WHERE action = $1 AND detail->>'failed' = 'true'`,
		audit.ActionLogin,
	).Scan(&action, &detail, &detailType); err != nil {
		t.Fatalf("查询失败登录审计失败：%v", err)
	}
	if action != audit.ActionLogin {
		t.Errorf("action = %q，期望 %q", action, audit.ActionLogin)
	}
	if detailType != "object" {
		t.Errorf("detail 的 JSON 类型 = %q，期望 object", detailType)
	}

	// 用户创建审计。
	var userID any
	if err := e.pool.QueryRow(t.Context(),
		`SELECT user_id FROM audit_logs WHERE action = $1`, audit.ActionUserCreate).Scan(&userID); err != nil {
		t.Fatalf("查询用户创建审计失败：%v", err)
	}
	if userID == nil {
		t.Error("用户创建审计应记录 user_id")
	}
}

// TestUnauthorizedWithoutSession 断言没有会话时受保护接口返回 401。
func TestUnauthorizedWithoutSession(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/users"} {
		rr := e.do(t, http.MethodGet, path, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s 无会话应返回 401，实际 HTTP %d（响应体 %s）", path, rr.Code, rr.Body.String())
		}
	}
}

// TestListUsers 断言用户列表只对 admin 开放且返回用户数组。
func TestListUsers(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	e.createUser(t, adminCookie, "hank", testUserPass, "user")

	rr := e.do(t, http.MethodGet, "/api/v1/users", nil, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("列出用户应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var list struct {
		Items []struct {
			Username string `json:"username"`
			Role     string `json:"role"`
		} `json:"items"`
	}
	decodeJSON(t, rr, &list)
	if len(list.Items) != 2 {
		t.Fatalf("用户数量 = %d，期望 2（响应体 %s）", len(list.Items), rr.Body.String())
	}
}

// TestSearchEndpointRequiresSession 断言检索接口必须登录。
//
// 检索接口已接线（Task 12/15），未登录时返回 401。
func TestSearchEndpointRequiresSession(t *testing.T) {
	e := newEnv(t)

	rr := e.do(t, http.MethodPost, "/api/v1/vulnerabilities/search", map[string]any{"software_name": "nginx"})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录检索应返回 401，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}
