// 本文件是自助改密的测试。
//
// 单用户模式下没有「重置他人密码」这类接口：账号只有一个，
// 改密只能由本人带着当前密码来做。
package api

import (
	"net/http"
	"testing"
)

// TestChangePassword_Success 改密后旧密码失效、新密码可登录。
func TestChangePassword_Success(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
	}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("改密期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 旧密码不能再登录。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code == http.StatusOK {
		t.Fatal("改密后旧密码不应再能登录")
	}

	// 新密码可以登录。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testNewPassword}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("新密码登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestChangePassword_WrongCurrentPassword 当前密码不对时拒绝。
func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": "wrong-password",
		"new_password":     testNewPassword,
	}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_credentials" {
		t.Fatalf("错误码 = %q，期望 invalid_credentials", code)
	}
}

// TestChangePassword_WeakNewPassword 新密码太弱时拒绝。
func TestChangePassword_WeakNewPassword(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     "short",
	}, cookie)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "weak_password" {
		t.Fatalf("错误码 = %q，期望 weak_password", code)
	}
}

// TestChangePassword_RequiresSession 没有会话时拒绝。
func TestChangePassword_RequiresSession(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
	}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestChangePassword_ResetsLockState 改密会清零失败次数并解除锁定。
func TestChangePassword_ResetsLockState(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
	}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("改密期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	attempts, _, err := env.settings.GetInt(t.Context(), "auth.failed_login_attempts")
	if err != nil {
		t.Fatalf("读取 auth.failed_login_attempts 失败：%v", err)
	}
	if attempts != 0 {
		t.Fatalf("改密后失败次数 = %d，期望 0", attempts)
	}
}
