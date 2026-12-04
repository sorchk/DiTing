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

// TestResetUserPassword_AdminOnly 只有 admin 能重置他人密码。
func TestResetUserPassword_AdminOnly(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	userID := e.createUser(t, adminCookie, "alice", testUserPass, "user")
	userCookie := e.login(t, "alice", testUserPass)

	// 普通用户重置自己的密码应被拒绝。
	rr := e.do(t, http.MethodPost, "/api/v1/users/"+userID+"/reset-password", nil, withCookie(userCookie))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("普通用户重置密码应 403，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// admin 重置成功，返回一次性临时密码。
	rr = e.do(t, http.MethodPost, "/api/v1/users/"+userID+"/reset-password", nil, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("admin 重置密码失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var body struct {
		TemporaryPassword  string `json:"temporary_password"`
		MustChangePassword bool   `json:"must_change_password"`
	}
	decodeJSON(t, rr, &body)
	if body.TemporaryPassword == "" {
		t.Error("响应里没有临时密码")
	}
	if !body.MustChangePassword {
		t.Error("must_change_password 应为 true")
	}

	// 原会话应被撤销。
	rr = e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(userCookie))
	if rr.Code != http.StatusUnauthorized {
		t.Errorf("重置密码后旧会话应失效，实际 HTTP %d", rr.Code)
	}

	// 临时密码可登录，且被标记为必须改密。
	newCookie := e.login(t, "alice", body.TemporaryPassword)
	rr = e.do(t, http.MethodGet, "/api/v1/auth/me", nil, withCookie(newCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("临时密码登录后读取资料失败：HTTP %d", rr.Code)
	}
	var me struct {
		MustChangePassword bool `json:"must_change_password"`
	}
	decodeJSON(t, rr, &me)
	if !me.MustChangePassword {
		t.Error("用临时密码登录后 must_change_password 应为 true")
	}

	// 必须改密的用户只能调用个人中心接口。
	rr = e.do(t, http.MethodGet, "/api/v1/users", nil, withCookie(newCookie))
	if rr.Code != http.StatusForbidden {
		t.Errorf("必须改密的用户访问用户管理应 403，实际 HTTP %d", rr.Code)
	}
	rr = e.do(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": body.TemporaryPassword,
		"new_password":     "alice-new-password",
	}, withCookie(newCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("必须改密的用户应能改密：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestResetUserPassword_UserNotFound 用户不存在时返回 404。
func TestResetUserPassword_UserNotFound(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)

	rr := e.do(t, http.MethodPost, "/api/v1/users/00000000-0000-0000-0000-000000000000/reset-password", nil,
		withCookie(adminCookie))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("期望 404，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}

// TestResetUserPassword_RevokesMCPTokens 重置密码时吊销该用户的 MCP 令牌。
func TestResetUserPassword_RevokesMCPTokens(t *testing.T) {
	e := newEnv(t)
	adminCookie := e.setupAdmin(t)
	userID := e.createUser(t, adminCookie, "bob", testUserPass, "user")

	const insertToken = `INSERT INTO mcp_tokens (id, name, token_prefix, token_hash, created_by)
	                     VALUES (gen_random_uuid(), 't', 'pfx', $1, $2)`
	if _, err := e.pool.Exec(t.Context(), insertToken, "hash-bob", userID); err != nil {
		t.Fatalf("插入 MCP 令牌失败：%v", err)
	}

	rr := e.do(t, http.MethodPost, "/api/v1/users/"+userID+"/reset-password", nil, withCookie(adminCookie))
	if rr.Code != http.StatusOK {
		t.Fatalf("重置密码失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	var revoked *bool
	if err := e.pool.QueryRow(t.Context(),
		`SELECT revoked_at IS NOT NULL FROM mcp_tokens WHERE token_hash = 'hash-bob'`).Scan(&revoked); err != nil {
		t.Fatalf("查询 MCP 令牌状态失败：%v", err)
	}
	if revoked == nil || !*revoked {
		t.Error("重置密码后 MCP 令牌应被吊销")
	}
}
