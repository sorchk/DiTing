package api_test

import (
	"net/http"
	"testing"
)

// TestChangePassword_Success 改密成功后旧密码失效、新密码可用。
func TestChangePassword_Success(t *testing.T) {
	e := newEnv(t)
	cookie := e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testAdminPass,
		"new_password":     "new-admin-password",
	}, withCookie(cookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("改密失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 旧密码应失效。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": testAdminPass,
	})
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("旧密码仍可登录：HTTP %d", rr.Code)
	}

	// 新密码应可用。
	rr = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"username": "admin",
		"password": "new-admin-password",
	})
	if rr.Code != http.StatusOK {
		t.Errorf("新密码无法登录：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestChangePassword_WrongCurrentPassword 当前密码错误时拒绝。
func TestChangePassword_WrongCurrentPassword(t *testing.T) {
	e := newEnv(t)
	cookie := e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": "not-the-password",
		"new_password":     "new-admin-password",
	}, withCookie(cookie))
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 HTTP %d", rr.Code)
	}
	if code := errorCode(t, rr); code != "invalid_credentials" {
		t.Errorf("错误码 = %q，期望 invalid_credentials", code)
	}
}

// TestChangePassword_WeakNewPassword 新密码过短时拒绝。
func TestChangePassword_WeakNewPassword(t *testing.T) {
	e := newEnv(t)
	cookie := e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testAdminPass,
		"new_password":     "short",
	}, withCookie(cookie))
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 HTTP %d", rr.Code)
	}
	if code := errorCode(t, rr); code != "weak_password" {
		t.Errorf("错误码 = %q，期望 weak_password", code)
	}
}

// TestChangePassword_RequiresSession 未登录时拒绝。
func TestChangePassword_RequiresSession(t *testing.T) {
	e := newEnv(t)

	rr := e.do(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testAdminPass,
		"new_password":     "new-admin-password",
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 HTTP %d", rr.Code)
	}
}
