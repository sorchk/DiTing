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
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

const (
	testSetupToken = "test-setup-token"
	// testEncKey 是测试用的 32 字节 AES-GCM 密钥（生产用 OTP_ENCRYPTION_KEY）。
	testEncKey    = "0123456789abcdef0123456789abcdef"
	testOrigin    = "http://localhost:9191"
	testAdminPass = "admin-password"
	testUserPass  = "user-password"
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

	// 单用户模式：认证状态存在 system_settings，路由必须拿到 Settings 服务。
	settingsSvc := settings.New(pool, []byte(testEncKey))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}

	gin.SetMode(gin.TestMode)
	return &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:    audit.New(pool),
			Settings: settingsSvc,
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
		"password":        testAdminPass,
		"display_name":    "管理员",
		"bootstrap_token": testSetupToken,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 初始化后处于「必须改密」状态，多数接口会被拦截。
	// 测试关心的是业务行为而不是改密流程，因此这里直接清掉该标记
	// （改密流程本身有 TestChangePassword_* 与 TestMustChangePasswordRestrictsEndpoints 覆盖）。
	if _, err := e.pool.Exec(t.Context(),
		`UPDATE system_settings SET value = 'false'::jsonb WHERE key = 'auth.must_change_password'`); err != nil {
		t.Fatalf("清理强制改密标记失败：%v", err)
	}
	return e.login(t, "admin", testAdminPass)
}

// login 登录并返回会话 Cookie 值。
func (e *env) login(t *testing.T, username, password string) string {
	t.Helper()
	_ = username // 单用户模式下登录只需要密码
	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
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

// TestSetupAndLoginFlow 覆盖初始化 → 登录 → 读取资料 → 登出的完整链路。
func TestSetupAndLoginFlow(t *testing.T) {
	e := newEnv(t)

	// 缺初始化令牌 → 403。
	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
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
		"password": testAdminPass,
	}, func(r *http.Request) { r.Header.Set("X-Setup-Token", "wrong") })
	if rr.Code != http.StatusForbidden {
		t.Fatalf("初始化令牌错误应返回 403，实际 HTTP %d", rr.Code)
	}

	// 正确的初始化令牌 → 201，且创建的是 admin。
	rr = e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testAdminPass,
		"display_name":    "管理员",
		"bootstrap_token": testSetupToken,
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化应返回 201，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	var created struct {
		OK                 bool   `json:"ok"`
		Username           string `json:"username"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	decodeJSON(t, rr, &created)
	if !created.OK || created.Username != "管理员" || !created.MustChangePassword {
		t.Errorf("初始化响应 = %+v，期望 ok=true username=管理员 must_change_password=true", created)
	}

	// 密码正确 → 200 + Set-Cookie。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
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
	// 单用户模式没有 id / email / role：账号信息来自 system_settings。
	for _, key := range []string{"username", "display_name", "must_change_password", "otp_enabled", "passkey_count"} {
		if _, ok := me[key]; !ok {
			t.Errorf("响应缺少字段 %q：%s", key, rr.Body.String())
		}
	}
	if me["username"] != "管理员" {
		t.Errorf("username = %v，期望 管理员", me["username"])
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

// TestLoginBeforeSetupReportsNotInitialized 断言系统尚未初始化时，
// 登录接口返回 setup_not_configured，前端据此引导用户去 /setup。
func TestLoginBeforeSetupReportsNotInitialized(t *testing.T) {
	e := newEnv(t)

	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": testAdminPass,
	})
	if rr.Code != http.StatusNotFound {
		t.Fatalf("未初始化时登录应返回 404，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "setup_not_configured" {
		t.Errorf("错误码 = %q，期望 setup_not_configured", code)
	}
}

// TestSetupOnlyOnce 断言初始化只能做一次。
func TestSetupOnlyOnce(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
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

	settingsSvc := settings.New(pool, []byte(testEncKey))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}

	gin.SetMode(gin.TestMode)
	e := &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:           pool,
			Cfg:            cfg,
			Sessions:       auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:          audit.New(pool),
			Settings:       settingsSvc,
			BootstrapToken: func(ctx context.Context) string { return stored },
		}),
	}

	// 令牌不匹配：拒绝，且错误码是「无效令牌」而不是「未配置令牌」。
	wrong := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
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

	settingsSvc := settings.New(pool, []byte(testEncKey))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}

	gin.SetMode(gin.TestMode)
	e := &env{
		pool: pool,
		cfg:  cfg,
		router: api.NewRouter(api.Deps{
			Pool:           pool,
			Cfg:            cfg,
			Sessions:       auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:          audit.New(pool),
			Settings:       settingsSvc,
			BootstrapToken: func(ctx context.Context) string { return "stored-but-not-authoritative" },
		}),
	}

	if rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testAdminPass,
		"bootstrap_token": "stored-but-not-authoritative",
	}); rr.Code != http.StatusForbidden {
		t.Fatalf("SETUP_TOKEN 配置时库内令牌不应生效，实际 HTTP %d（%s）", rr.Code, rr.Body.String())
	}

	if rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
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

	// 单用户模式只有一个身份，不存在「用户不存在」这类可区分的失败：
	// 两次错误密码的响应必须完全一致。
	wrong := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "wrong-password",
	})
	unknown := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "another-wrong-password",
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
			"password": "wrong-password",
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误密码应返回 401，实际 HTTP %d（响应体 %s）", i, rr.Code, rr.Body.String())
		}
	}

	// 第 6 次即使密码正确也应被拒绝。
	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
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
			"password": "wrong-password",
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败应返回 401，实际 HTTP %d", i+1, rr.Code)
		}
		// 单用户模式下账号维度先于 IP 维度触发锁定，会掩盖 IP 维度的计数：
		// 每轮清掉账号级锁定与计数，让失败次数只在 IP 维度上累积。
		if _, err := e.pool.Exec(t.Context(),
			`UPDATE system_settings SET value = 'null'::jsonb
			  WHERE key IN ('auth.locked_until', 'auth.failed_login_attempts')`); err != nil {
			t.Fatalf("清理账号级限流状态失败：%v", err)
		}
	}

	rr := e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": testAdminPass,
	})
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("IP 维度超限应返回 429，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "ip_rate_limited" {
		t.Errorf("错误码 = %q，期望 ip_rate_limited", code)
	}
}

func TestCSRFHeaderRequired(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)

	payload := map[string]any{
		"current_password": testAdminPass,
		"new_password":     testUserPass,
	}

	// 缺自定义头 → 403。
	rr := e.do(t, http.MethodPost, "/api/v1/profile/password", payload,
		withCookie(adminCookie), withoutCSRF())
	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺 X-DiTing-Request 应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "csrf_failed" {
		t.Errorf("错误码 = %q，期望 csrf_failed", code)
	}

	// 来源不匹配 → 403。
	rr = e.do(t, http.MethodPost, "/api/v1/profile/password", payload,
		withCookie(adminCookie), withOrigin("http://evil.example.com"))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("Origin 不匹配应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	// 缺 Origin/Referer → 403。
	rr = e.do(t, http.MethodPost, "/api/v1/profile/password", payload,
		withCookie(adminCookie), withoutOrigin())
	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺 Origin/Referer 应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	// 头与来源都正确 → 通过（200）。
	rr = e.do(t, http.MethodPost, "/api/v1/profile/password", payload, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("头与来源正确应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

func TestMustChangePasswordRestrictsEndpoints(t *testing.T) {
	e := newEnv(t)
	cookie := e.setupAdmin(t)

	// setup 之后 auth.must_change_password 本来就是 true；这里显式再置一次，
	// 确保断言的不是初始化默认值的巧合。
	if _, err := e.pool.Exec(t.Context(),
		`UPDATE system_settings SET value = 'true'::jsonb WHERE key = 'auth.must_change_password'`); err != nil {
		t.Fatalf("更新强制改密标记失败：%v", err)
	}
	if _, err := e.pool.Exec(t.Context(),
		`UPDATE system_settings SET value = 'null'::jsonb WHERE key = 'auth.failed_login_attempts'`); err != nil {
		t.Fatalf("清理失败计数失败：%v", err)
	}

	rr := e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(cookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("必须改密时读取资料应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	// 检索接口在「必须改密」期间应被拒绝。
	rr = e.do(t, http.MethodPost, "/api/v1/vulnerabilities/search",
		map[string]any{"software_name": "nginx"}, withCookie(cookie))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("必须改密时调用检索应返回 403，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := errorCode(t, rr); code != "password_change_required" {
		t.Errorf("错误码 = %q，期望 password_change_required", code)
	}

	// 登出仍然允许。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/logout", nil, withCookie(cookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("必须改密时登出应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
}

// TestAuditRecordsWritten 断言登录失败与初始化写入了对应的审计记录，
// 且新记录的 username 字段按口径落库（用户操作写显示名，系统触发写 system）。
func TestAuditRecordsWritten(t *testing.T) {
	e := newEnv(t)
	cookie := e.setupAdmin(t)
	_ = cookie

	// 一次失败登录（密码错误）。
	e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": "wrong-password",
	})

	var (
		action   string
		detail   []byte
		dtype    string
		username string
	)
	if err := e.pool.QueryRow(t.Context(),
		`SELECT action, detail, jsonb_typeof(detail), username FROM audit_logs
		  WHERE action = $1 AND detail->>'failed' = 'true'`,
		audit.ActionLogin,
	).Scan(&action, &detail, &dtype, &username); err != nil {
		t.Fatalf("查询失败登录审计失败：%v", err)
	}
	if action != audit.ActionLogin {
		t.Errorf("action = %q，期望 %q", action, audit.ActionLogin)
	}
	if dtype != "object" {
		t.Errorf("detail 的 JSON 类型 = %q，期望 object", dtype)
	}
	if username == "" {
		t.Error("失败登录审计的 username 不应为空")
	}

	// 初始化流程的审计（setup 写入 user.create）。
	var setupUsername string
	if err := e.pool.QueryRow(t.Context(),
		`SELECT username FROM audit_logs WHERE action = $1`, audit.ActionUserCreate,
	).Scan(&setupUsername); err != nil {
		t.Fatalf("查询初始化审计失败：%v", err)
	}
	if setupUsername == "" {
		t.Error("初始化审计的 username 不应为空")
	}
}

// TestUnauthorizedWithoutSession 断言没有会话时受保护接口返回 401。
func TestUnauthorizedWithoutSession(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin(t)

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/settings"} {
		rr := e.do(t, http.MethodGet, path, nil)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s 无会话应返回 401，实际 HTTP %d（响应体 %s）", path, rr.Code, rr.Body.String())
		}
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
