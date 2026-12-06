// 本文件是二次因子（MFA）的测试。
//
// 单用户模式下的存储形态：
//   - auth.otp_secret      动态口令密钥，密文信封入库；
//   - auth.otp_enabled     开关；
//   - auth.otp_confirmed_at 确认时间；
//   - auth.recovery_codes  恢复码数组，**只存 SHA-256 哈希**；
//   - auth_challenges      登录用的 challenge 表，不再有 user_id 列。
package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// enableOTPInSettings 直接把账号置为「已启用 TOTP」状态。
func enableOTPInSettings(t *testing.T, env *singleUserEnv, secret string) {
	t.Helper()
	if err := env.settings.Set(t.Context(), settings.KeyAuthOTPEnabled, true, false); err != nil {
		t.Fatalf("写入 auth.otp_enabled 失败：%v", err)
	}
	if err := env.settings.Set(t.Context(), settings.KeyAuthOTPSecret, secret, true); err != nil {
		t.Fatalf("写入 auth.otp_secret 失败：%v", err)
	}
	if err := env.settings.Set(t.Context(), settings.KeyAuthOTPConfirmedAt, nowRFC3339(), false); err != nil {
		t.Fatalf("写入 auth.otp_confirmed_at 失败：%v", err)
	}
}

// TestOTPSetupAndConfirm 走一遍「生成密钥 → 确认启用」，确认时返回 8 组恢复码。
func TestOTPSetupAndConfirm(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	// 生成密钥：此时还没生效。
	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/otp/setup",
		map[string]any{"current_password": testPassword}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("生成密钥期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var setupBody struct {
		Secret          string `json:"secret"`
		ProvisioningURI string `json:"provisioning_uri"`
	}
	decodeJSONBody(t, rr, &setupBody)
	if setupBody.Secret == "" || setupBody.ProvisioningURI == "" {
		t.Fatalf("密钥响应不完整：%s", rr.Body.String())
	}

	enabled, _, err := env.settings.GetBool(t.Context(), settings.KeyAuthOTPEnabled)
	if err != nil {
		t.Fatalf("读取 auth.otp_enabled 失败：%v", err)
	}
	if enabled {
		t.Fatal("确认之前 auth.otp_enabled 不应为 true")
	}

	// 确认启用：需要一次有效动态口令。
	code, err := auth.TOTPCode(setupBody.Secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/otp/confirm",
		map[string]any{"code": code}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("确认启用期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var confirmBody struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	decodeJSONBody(t, rr, &confirmBody)
	if len(confirmBody.RecoveryCodes) != 8 {
		t.Fatalf("恢复码数量 = %d，期望 8", len(confirmBody.RecoveryCodes))
	}

	// 库里只存哈希，不存明文。
	var stored []auth.RecoveryCode
	if _, err := env.settings.GetJSON(t.Context(), settings.KeyAuthRecoveryCodes, &stored); err != nil {
		t.Fatalf("读取 auth.recovery_codes 失败：%v", err)
	}
	if len(stored) != 8 {
		t.Fatalf("入库的恢复码数量 = %d，期望 8", len(stored))
	}
	for _, item := range stored {
		if item.CodeHash == "" {
			t.Fatal("恢复码哈希为空")
		}
		if item.UsedAt != nil {
			t.Fatal("新生成的恢复码不应带使用时间")
		}
		for _, plain := range confirmBody.RecoveryCodes {
			if item.CodeHash == plain {
				t.Fatal("恢复码明文不应入库")
			}
		}
	}

	// 开关与确认时间已落库。
	enabled, _, err = env.settings.GetBool(t.Context(), settings.KeyAuthOTPEnabled)
	if err != nil {
		t.Fatalf("读取 auth.otp_enabled 失败：%v", err)
	}
	if !enabled {
		t.Fatal("确认之后 auth.otp_enabled 应为 true")
	}
	confirmedAt, _, err := env.settings.GetString(t.Context(), settings.KeyAuthOTPConfirmedAt)
	if err != nil {
		t.Fatalf("读取 auth.otp_confirmed_at 失败：%v", err)
	}
	if confirmedAt == "" {
		t.Fatal("确认之后应当写 auth.otp_confirmed_at")
	}
}

// TestOTPSetupRequiresCurrentPassword 生成密钥必须提供正确的当前密码。
func TestOTPSetupRequiresCurrentPassword(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/otp/setup",
		map[string]any{"current_password": "wrong-password"}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_credentials" {
		t.Fatalf("错误码 = %q，期望 invalid_credentials", code)
	}
}

// TestLoginWithOTPRequiresSecondFactor 启用动态口令后登录不再直接下发会话。
func TestLoginWithOTPRequiresSecondFactor(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)

	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var body struct {
		NeedSecondFactor bool     `json:"need_second_factor"`
		ChallengeID      string   `json:"challenge_id"`
		AvailableFactors []string `json:"available_factors"`
	}
	decodeJSONBody(t, rr, &body)
	if !body.NeedSecondFactor {
		t.Fatalf("期望 need_second_factor=true，响应体 %s", rr.Body.String())
	}
	if body.ChallengeID == "" {
		t.Fatal("响应里缺少 challenge_id")
	}
	if len(body.AvailableFactors) == 0 {
		t.Fatal("响应里缺少 available_factors")
	}
	if cookieFrom(rr) != "" {
		t.Fatal("二次因子未完成前不应下发会话 Cookie")
	}
}

// TestLoginOTPCompletesLogin 用动态口令完成登录，challenge 一次性。
func TestLoginOTPCompletesLogin(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)

	challengeID := loginChallengeID(t, env)
	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}

	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login/otp",
		map[string]any{"challenge_id": challengeID, "code": code}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("二次因子登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if cookieFrom(rr) == "" {
		t.Fatal("二次因子登录成功后应当下发会话 Cookie")
	}

	// 同一个 challenge 不能重复使用。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login/otp",
		map[string]any{"challenge_id": challengeID, "code": code}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("重复使用 challenge 期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "challenge_invalid" {
		t.Fatalf("错误码 = %q，期望 challenge_invalid", code)
	}
}

// TestLoginRecoveryConsumesCode 用恢复码完成登录，恢复码一次性。
func TestLoginRecoveryConsumesCode(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)

	// 造一条已哈希的恢复码。
	plain := "RECOVERY-CODE-1"
	codes := []auth.RecoveryCode{{
		CodeHash:  auth.HashRecoveryCode(plain),
		CreatedAt: nowRFC3339(),
	}}
	if err := env.settings.Set(t.Context(), settings.KeyAuthRecoveryCodes, codes, false); err != nil {
		t.Fatalf("写入 auth.recovery_codes 失败：%v", err)
	}

	challengeID := loginChallengeID(t, env)
	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login/recovery",
		map[string]any{"challenge_id": challengeID, "code": plain}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("恢复码登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if cookieFrom(rr) == "" {
		t.Fatal("恢复码登录成功后应当下发会话 Cookie")
	}

	// 恢复码用掉后不能再次使用。
	var stored []auth.RecoveryCode
	if _, err := env.settings.GetJSON(t.Context(), settings.KeyAuthRecoveryCodes, &stored); err != nil {
		t.Fatalf("读取 auth.recovery_codes 失败：%v", err)
	}
	if len(stored) != 1 || stored[0].UsedAt == nil {
		t.Fatalf("恢复码应当被标记为已使用：%+v", stored)
	}

	challengeID = loginChallengeID(t, env)
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login/recovery",
		map[string]any{"challenge_id": challengeID, "code": plain}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("重复使用恢复码期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_second_factor" {
		t.Fatalf("错误码 = %q，期望 invalid_second_factor", code)
	}
}

// TestOTPDisable 停用动态口令需要当前密码 + 有效动态口令。
func TestOTPDisable(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)
	cookie := env.loginWithOTP(t, testPassword, secret)

	// 密码不对：拒绝。
	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/otp/disable",
		map[string]any{"current_password": "wrong-password"}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误时期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 动态口令不对：拒绝。
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/otp/disable",
		map[string]any{"current_password": testPassword, "code": "000000"}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("动态口令错误时期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 两者都对：停用成功。
	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/otp/disable",
		map[string]any{"current_password": testPassword, "code": code}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("停用动态口令期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	enabled, _, err := env.settings.GetBool(t.Context(), settings.KeyAuthOTPEnabled)
	if err != nil {
		t.Fatalf("读取 auth.otp_enabled 失败：%v", err)
	}
	if enabled {
		t.Fatal("停用之后 auth.otp_enabled 应为 false")
	}
	otpSecret, _, err := env.settings.GetString(t.Context(), settings.KeyAuthOTPSecret)
	if err != nil {
		t.Fatalf("读取 auth.otp_secret 失败：%v", err)
	}
	if otpSecret != "" {
		t.Fatal("停用之后 auth.otp_secret 应当被清空")
	}

	// 停用后登录不再需要第二因子。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("停用后登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if cookieFrom(rr) == "" {
		t.Fatal("停用后登录应当直接下发会话 Cookie")
	}
}

// TestChangePasswordRequiresSecondFactor 启用动态口令后改密必须过第二因子。
func TestChangePasswordRequiresSecondFactor(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)
	cookie := env.loginWithOTP(t, testPassword, secret)

	// 缺第二因子：拒绝。
	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
	}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("缺第二因子期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if code := errorCodeOf(t, rr); code != "invalid_second_factor" {
		t.Fatalf("错误码 = %q，期望 invalid_second_factor", code)
	}

	// 带动态口令：改密成功。
	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/password", map[string]any{
		"current_password": testPassword,
		"new_password":     testNewPassword,
		"code":             code,
	}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("改密期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 旧密码失效，新密码可登录。
	rr = env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code == http.StatusOK {
		t.Fatal("改密后旧密码不应再能登录")
	}
}

// TestProfileFactorsReportsState 二次因子状态视图。
func TestProfileFactorsReportsState(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)
	cookie := env.loginWithOTP(t, testPassword, secret)

	plain := "RECOVERY-CODE-1"
	codes := []auth.RecoveryCode{{
		CodeHash:  auth.HashRecoveryCode(plain),
		CreatedAt: nowRFC3339(),
	}}
	if err := env.settings.Set(t.Context(), settings.KeyAuthRecoveryCodes, codes, false); err != nil {
		t.Fatalf("写入 auth.recovery_codes 失败：%v", err)
	}

	rr := env.doWith(t, http.MethodGet, "/api/v1/profile/factors", nil, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("查询因子状态期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var view struct {
		OTPEnabled        bool    `json:"otp_enabled"`
		OTPConfirmedAt    *string `json:"otp_confirmed_at"`
		PasskeyCount      int     `json:"passkey_count"`
		RecoveryRemaining int     `json:"recovery_codes_remaining"`
	}
	decodeJSONBody(t, rr, &view)
	if !view.OTPEnabled {
		t.Fatal("otp_enabled 应为 true")
	}
	if view.OTPConfirmedAt == nil {
		t.Fatal("otp_confirmed_at 不应为空")
	}
	if view.PasskeyCount != 0 {
		t.Fatalf("passkey_count = %d，期望 0", view.PasskeyCount)
	}
	if view.RecoveryRemaining != 1 {
		t.Fatalf("recovery_codes_remaining = %d，期望 1", view.RecoveryRemaining)
	}
}

// TestProfileUpdateRequiresCurrentPassword 修改显示名必须提供当前密码。
func TestProfileUpdateRequiresCurrentPassword(t *testing.T) {
	env := newSingleUserEnv(t)
	seedTestAccount(t, env.settings, testAccount{Username: "DiTing", Password: testPassword})
	cookie := env.login(t, testPassword)

	rr := env.doWith(t, http.MethodPatch, "/api/v1/profile",
		map[string]any{"display_name": "新名字", "current_password": "wrong-password"}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	rr = env.doWith(t, http.MethodPatch, "/api/v1/profile",
		map[string]any{"display_name": "新名字", "current_password": testPassword}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("修改显示名期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	name, _, err := env.settings.GetString(t.Context(), settings.KeyAuthUsername)
	if err != nil {
		t.Fatalf("读取 auth.username 失败：%v", err)
	}
	if name != "新名字" {
		t.Fatalf("auth.username = %q，期望 新名字", name)
	}
}

// TestRecoveryRegenerateRequiresSecondFactor 重新生成恢复码在启用 TOTP 时要过第二因子。
func TestRecoveryRegenerateRequiresSecondFactor(t *testing.T) {
	env := newSingleUserEnv(t)
	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	seedTestAccount(t, env.settings, testAccount{Password: testPassword})
	enableOTPInSettings(t, env, secret)
	cookie := env.loginWithOTP(t, testPassword, secret)

	// 缺第二因子：拒绝。
	rr := env.doWith(t, http.MethodPost, "/api/v1/profile/recovery/regenerate",
		map[string]any{"current_password": testPassword}, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("缺第二因子期望 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 带动态口令：生成 8 组新恢复码。
	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}
	rr = env.doWith(t, http.MethodPost, "/api/v1/profile/recovery/regenerate",
		map[string]any{"current_password": testPassword, "code": code}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("重新生成恢复码期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var body struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	decodeJSONBody(t, rr, &body)
	if len(body.RecoveryCodes) != 8 {
		t.Fatalf("恢复码数量 = %d，期望 8", len(body.RecoveryCodes))
	}
}

// loginChallengeID 走一次登录，取回待完成的 challenge ID。
func loginChallengeID(t *testing.T, env *singleUserEnv) string {
	t.Helper()
	rr := env.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": testPassword}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var body struct {
		NeedSecondFactor bool   `json:"need_second_factor"`
		ChallengeID      string `json:"challenge_id"`
	}
	decodeJSONBody(t, rr, &body)
	if !body.NeedSecondFactor || body.ChallengeID == "" {
		t.Fatalf("期望返回 challenge_id，响应体 %s", rr.Body.String())
	}
	return body.ChallengeID
}
