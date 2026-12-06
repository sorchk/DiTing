// 本文件是认证主流程（初始化、登录、登出、读取资料）的测试。
//
// 单用户模式：没有用户名、没有用户表、没有角色。
// 账号状态写在 system_settings 的 auth.* 键上，测试夹具见 testenv_test.go。
package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// TestSetupAndLoginFlow 覆盖「初始化 → 登录 → 读取资料」的完整链路。
func TestSetupAndLoginFlow(t *testing.T) {
	env := newSingleUserEnv(t)

	// 未初始化时登录：404 setup_not_configured。
	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("未初始化登录期望 404，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "setup_not_configured" {
		t.Fatalf("未初始化登录错误码 = %q，期望 setup_not_configured", code)
	}

	// 初始化：201。
	rr = env.doWith(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testPassword,
		"display_name":    "DiTing",
		"bootstrap_token": testSetupToken,
	}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化期望 201，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var setupBody struct {
		OK                 bool `json:"ok"`
		MustChangePassword bool `json:"must_change_password"`
	}
	decodeJSONBody(t, rr, &setupBody)
	if !setupBody.OK || !setupBody.MustChangePassword {
		t.Fatalf("初始化响应 = %s，期望 ok=true 且 must_change_password=true", rr.Body.String())
	}

	// 重复初始化：409 setup_already_completed。
	rr = env.doWith(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testPassword,
		"bootstrap_token": testSetupToken,
	}, "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("重复初始化期望 409，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "setup_already_completed" {
		t.Fatalf("重复初始化错误码 = %q，期望 setup_already_completed", code)
	}

	// 登录：200 + 会话 Cookie。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	cookie := cookieFrom(rr)
	if cookie == "" {
		t.Fatalf("登录响应里没有会话 Cookie：%s", rr.Body.String())
	}

	// 读取资料：单用户没有角色字段。
	rr = env.doWith(t, http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("读取资料期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var me struct {
		Username           string `json:"username"`
		DisplayName        string `json:"display_name"`
		MustChangePassword bool   `json:"must_change_password"`
		OTPEnabled         bool   `json:"otp_enabled"`
		PasskeyCount       int    `json:"passkey_count"`
		LastLoginAt        string `json:"last_login_at"`
		CreatedAt          string `json:"created_at"`
	}
	decodeJSONBody(t, rr, &me)
	if me.Username != "DiTing" || me.DisplayName != "DiTing" {
		t.Fatalf("资料里的用户名 = %q/%q，期望 DiTing", me.Username, me.DisplayName)
	}
	if !me.MustChangePassword {
		t.Fatal("初始化后的账号应当处于必须改密状态")
	}
	if me.OTPEnabled || me.PasskeyCount != 0 {
		t.Fatalf("资料里的二次因子状态不对：otp_enabled=%v passkey_count=%d", me.OTPEnabled, me.PasskeyCount)
	}
	if me.LastLoginAt == "" || me.CreatedAt == "" {
		t.Fatalf("资料里缺少登录时间或创建时间：%s", rr.Body.String())
	}
}

// TestSetupWithoutBootstrapTokenSucceeds 请求体没带 bootstrap_token 表示不校验。
func TestSetupWithoutBootstrapTokenSucceeds(t *testing.T) {
	env := newSingleUserEnv(t)

	rr := env.doWith(t, http.MethodPost, "/api/v1/setup",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("未带初始化令牌的初始化期望 201，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestSetupRejectsWrongBootstrapToken 带了初始化令牌就必须匹配。
func TestSetupRejectsWrongBootstrapToken(t *testing.T) {
	env := newSingleUserEnv(t)

	rr := env.doWith(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testPassword,
		"bootstrap_token": "wrong-token",
	}, "")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("错误的初始化令牌期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_setup_token" {
		t.Fatalf("错误码 = %q，期望 invalid_setup_token", code)
	}
}

// TestSetupTokenFromSettings 服务端令牌只存在设置表里时也能校验通过。
func TestSetupTokenFromSettings(t *testing.T) {
	env := newSingleUserEnv(t)
	// 环境变量里没有令牌时，才回落到设置表里的 auth.setup_token。
	env.cfg.SetupToken = ""

	if err := env.settings.Set(t.Context(), settings.KeySetupToken, "stored-token", false); err != nil {
		t.Fatalf("写入初始化令牌失败：%v", err)
	}

	rr := env.doWith(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testPassword,
		"bootstrap_token": "stored-token",
	}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化期望 201，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestSetupTokenNotConfigured 服务端没有令牌时，带令牌的请求直接拒绝。
func TestSetupTokenNotConfigured(t *testing.T) {
	pool := newTestPool(t)
	cfg := newTestCfg()
	cfg.SetupToken = ""
	svc := newTestSettings(t, pool)

	gin.SetMode(gin.TestMode)
	router := NewRouter(Deps{
		Pool:     pool,
		Cfg:      cfg,
		Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
		Audit:    audit.New(pool),
		Settings: svc,
	})

	raw, err := json.Marshal(map[string]any{
		"password":        testPassword,
		"bootstrap_token": testSetupToken,
	})
	if err != nil {
		t.Fatalf("序列化请求体失败：%v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/setup", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DiTing-Request", "1")
	req.Header.Set("Origin", testOrigin)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("服务端没有初始化令牌时期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "setup_token_not_configured" {
		t.Fatalf("错误码 = %q，期望 setup_token_not_configured", code)
	}
}

// TestLoginWrongPasswordRejects 密码错误返回统一的 401。
func TestLoginWrongPasswordRejects(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": "wrong-password"}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_credentials" {
		t.Fatalf("错误码 = %q，期望 invalid_credentials", code)
	}
	if cookieFrom(rr) != "" {
		t.Fatal("密码错误不应下发会话 Cookie")
	}
}

// TestLoginRateLimitLocks 连错 5 次后账号被锁定。
func TestLoginRateLimitLocks(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	for i := 0; i < 5; i++ {
		rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
			map[string]any{"password": "wrong-password"}, "")
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误登录期望 401，实际 HTTP %d，响应体 %s", i+1, rr.Code, rr.Body.String())
		}
	}

	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": "wrong-password"}, "")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("锁定后的登录期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "account_locked" {
		t.Fatalf("错误码 = %q，期望 account_locked", code)
	}

	// 锁定期间即使密码正确也拒绝。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusForbidden {
		t.Fatalf("锁定期间用正确密码登录期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestIPRateLimitBlocks 同一来源失败次数过多后被限流。
func TestIPRateLimitBlocks(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	blocked := false
	for i := 0; i < 30; i++ {
		// 账号维度的锁定与 IP 维度无关，每次都把账号计数清零，
		// 让失败记录都落到 IP 维度上。
		if err := env.settings.Set(t.Context(), settings.KeyAuthFailedLoginAttempts, 0, false); err != nil {
			t.Fatalf("重置失败计数失败：%v", err)
		}
		if err := env.settings.Set(t.Context(), settings.KeyAuthLockedUntil, "", false); err != nil {
			t.Fatalf("重置锁定时间失败：%v", err)
		}

		rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
			map[string]any{"password": "wrong-password"}, "")
		if rr.Code == http.StatusTooManyRequests {
			if code := errorCodeOf(t, rr); code != "ip_rate_limited" {
				t.Fatalf("错误码 = %q，期望 ip_rate_limited", code)
			}
			blocked = true
			break
		}
	}
	if !blocked {
		t.Fatal("同一来源连续失败后应当被限流")
	}
}

// TestCSRFHeaderRequired 状态变更请求缺少自定义头时被拦下。
func TestCSRFHeaderRequired(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 头期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "csrf_failed" {
		t.Fatalf("错误码 = %q，期望 csrf_failed", code)
	}
}

// TestMustChangePasswordRestrictsEndpoints 必须改密时只放行白名单接口。
func TestMustChangePasswordRestrictsEndpoints(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{
		Password:           testPassword,
		MustChangePassword: true,
	})
	cookie := env.login(t, testPassword)

	// 放行：读取资料。
	rr := env.doWith(t, http.MethodGet, "/api/v1/auth/me", nil, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("读取资料期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 拦截：其它业务接口。
	rr = env.doWith(t, http.MethodGet, "/api/v1/settings", nil, cookie)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("必须改密时访问设置接口期望 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "password_change_required" {
		t.Fatalf("错误码 = %q，期望 password_change_required", code)
	}

	// 放行：改密接口本身。
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
	}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("改密期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestAuditRecordsWritten 登录会写审计日志（用户名取自 auth.username）。
func TestAuditRecordsWritten(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Username: "运维", Password: testPassword})

	cookie := env.login(t, testPassword)
	_ = cookie

	var count int
	if err := env.pool.QueryRow(t.Context(),
		`SELECT COUNT(*) FROM audit_logs WHERE username = $1 AND action = $2`,
		"运维", audit.ActionLogin).Scan(&count); err != nil {
		t.Fatalf("查询审计日志失败：%v", err)
	}
	if count == 0 {
		t.Fatal("登录后应当写��审计日志")
	}
}

// TestUnauthorizedWithoutSession 没会话时业务接口一律 401。
func TestUnauthorizedWithoutSession(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	for _, path := range []string{"/api/v1/auth/me", "/api/v1/settings", "/api/v1/mcp-tokens"} {
		rr := env.doWith(t, http.MethodGet, path, nil, "")
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s 无会话期望 401，实际 HTTP %d，响应体 %s", path, rr.Code, rr.Body.String())
		}
	}
}

// TestSearchEndpointRequiresSession 检索接口需要会话。
func TestSearchEndpointRequiresSession(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	rr := env.doWith(t, http.MethodPost, "/api/v1/vulnerabilities/search",
		map[string]any{"keyword": "nginx"}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("检索接口无会话期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}
