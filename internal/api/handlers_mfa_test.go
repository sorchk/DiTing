// 本文件是多因子认证接口（M1.5-01 / M1.5-05 / M1.5-06）的测试。
package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// 多因子接口在测试里的路径。
const (
	mfaLoginPath         = "/api/v1/auth/login"
	mfaLoginOTPPath      = "/api/v1/auth/login/otp"
	mfaLoginRecoveryPath = "/api/v1/auth/login/recovery"
	mfaFactorsPath       = "/api/v1/profile/factors"
	mfaOTPSetupPath      = "/api/v1/profile/otp/setup"
	mfaOTPConfirmPath    = "/api/v1/profile/otp/confirm"
	mfaOTPDisablePath    = "/api/v1/profile/otp/disable"
	mfaRecoveryRegenPath = "/api/v1/profile/recovery/regenerate"
	mfaProfilePath       = "/api/v1/profile"
	mfaPasswordPath      = "/api/v1/profile/password"
)

// mfaEnv 是多因子接口的测试环境。
type mfaEnv struct {
	pool     *pgxpool.Pool
	server   *server
	router   *gin.Engine
	settings *settings.Service
}

// newMFAEnv 构造测试环境。
func newMFAEnv(t *testing.T) *mfaEnv {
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
	svc := settings.New(pool, []byte("0123456789abcdef0123456789abcdef"))

	s := &server{
		deps: Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Settings: svc,
		},
		limiter: auth.NewLimiter(pool),
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST(mfaLoginPath, s.handleLogin)
	r.POST(mfaLoginOTPPath, s.handleLoginOTP)
	r.POST(mfaLoginRecoveryPath, s.handleLoginRecovery)
	r.GET(mfaFactorsPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleProfileFactors)
	r.PATCH(mfaProfilePath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleProfileUpdate)
	r.POST(mfaOTPSetupPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleOTPSetup)
	r.POST(mfaOTPConfirmPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleOTPConfirm)
	r.POST(mfaOTPDisablePath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleOTPDisable)
	r.POST(mfaRecoveryRegenPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleRecoveryRegenerate)
	r.POST(mfaPasswordPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleChangePassword)

	return &mfaEnv{pool: pool, server: s, router: r, settings: svc}
}

// createUser 创建一个带真实密码哈希的用户，返回用户 ID。
func (e *mfaEnv) createUser(t *testing.T, username, password string) uuid.UUID {
	t.Helper()

	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("密码哈希失败：%v", err)
	}
	var id uuid.UUID
	err = e.pool.QueryRow(t.Context(),
		`INSERT INTO users (username, password_hash, role, is_active)
		 VALUES ($1, $2, 'admin', TRUE) RETURNING id`, username, hash).Scan(&id)
	if err != nil {
		t.Fatalf("创建用户失败：%v", err)
	}
	return id
}

// sessionFor 为用户建立一个会话，返回 Cookie 值。
func (e *mfaEnv) sessionFor(t *testing.T, userID uuid.UUID) string {
	t.Helper()

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), userID, "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// do 发起一次请求。
func (e *mfaEnv) do(t *testing.T, method, path, body, cookie string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
	}
	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// enableOTP 为用户生成并启用 TOTP，返回密钥。
func (e *mfaEnv) enableOTP(t *testing.T, userID uuid.UUID) string {
	t.Helper()

	secret, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	enc, err := e.settings.EncryptSecret(secret)
	if err != nil {
		t.Fatalf("加密密钥失败：%v", err)
	}
	_, err = e.pool.Exec(t.Context(),
		`UPDATE users SET otp_secret_encrypted = $2, otp_enabled = TRUE, otp_confirmed_at = NOW() WHERE id = $1`,
		userID, enc)
	if err != nil {
		t.Fatalf("启用 TOTP 失败：%v", err)
	}
	return secret
}

// addRecoveryCodes 给用户写入恢复码，返回明文列表。
func (e *mfaEnv) addRecoveryCodes(t *testing.T, userID uuid.UUID, n int) []string {
	t.Helper()

	var codes []string
	for i := 0; i < n; i++ {
		code, err := auth.GenerateRecoveryCodes()
		if err != nil {
			t.Fatalf("生成恢复码失败：%v", err)
		}
		codes = append(codes, code...)
	}
	for _, code := range codes {
		_, err := e.pool.Exec(t.Context(),
			`INSERT INTO user_recovery_codes (user_id, code_hash) VALUES ($1, $2)`,
			userID, auth.HashRecoveryCode(code))
		if err != nil {
			t.Fatalf("写入恢复码失败：%v", err)
		}
	}
	return codes
}

// TestLoginWithoutSecondFactor 建立会话。
func TestLoginWithoutSecondFactor(t *testing.T) {
	env := newMFAEnv(t)
	env.createUser(t, "admin", "password123")

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var resp struct {
		RequiresSecondFactor bool   `json:"requires_second_factor"`
		ChallengeID          string `json:"challenge_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.RequiresSecondFactor {
		t.Error("未启用第二因子时不应要求二次验证")
	}
	if resp.ChallengeID != "" {
		t.Error("未启用第二因子时不应签发 challenge")
	}
	if cookie := rr.Result().Cookies(); len(cookie) == 0 {
		t.Error("登录成功应下发会话 Cookie")
	}
}

// TestLoginWithOTPRequiresSecondFactor 启用 TOTP 后登录不再直接建会话。
func TestLoginWithOTPRequiresSecondFactor(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	env.enableOTP(t, userID)

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var resp struct {
		RequiresSecondFactor bool     `json:"requires_second_factor"`
		ChallengeID          string   `json:"challenge_id"`
		AvailableFactors     []string `json:"available_factors"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !resp.RequiresSecondFactor {
		t.Fatal("启用 TOTP 后应要求二次验证")
	}
	if resp.ChallengeID == "" {
		t.Fatal("应签发 challenge")
	}
	if !containsFactor(resp.AvailableFactors, factorOTP) {
		t.Errorf("可用因子应含 otp：%v", resp.AvailableFactors)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Error("二次因子验证通过前不应建立会话")
	}
}

// TestLoginOTPCompletesLogin 用验证码完成登录，且 challenge 只能消费一次。
func TestLoginOTPCompletesLogin(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	secret := env.enableOTP(t, userID)

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")
	var resp struct {
		ChallengeID string `json:"challenge_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	body := `{"challenge_id":"` + resp.ChallengeID + `","code":"` + code + `"}`
	rr = env.do(t, http.MethodPost, mfaLoginOTPPath, body, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Error("验证通过后应下发会话 Cookie")
	}

	// 同一个 challenge 不能重复使用。
	rr = env.do(t, http.MethodPost, mfaLoginOTPPath, body, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("重复使用 challenge 应返回 401，实际 %d", rr.Code)
	}
}

// TestLoginOTPRejectsWrongCode 验证码错误时不建会话。
func TestLoginOTPRejectsWrongCode(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	env.enableOTP(t, userID)

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")
	var resp struct {
		ChallengeID string `json:"challenge_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	rr = env.do(t, http.MethodPost, mfaLoginOTPPath,
		`{"challenge_id":"`+resp.ChallengeID+`","code":"000000"}`, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("错误验证码应返回 401，实际 %d", rr.Code)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Error("验证失败不应下发会话 Cookie")
	}
}

// TestLoginRecoveryConsumesCode 恢复码可用且一次性。
func TestLoginRecoveryConsumesCode(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	env.enableOTP(t, userID)
	codes := env.addRecoveryCodes(t, userID, 1)

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")
	var resp struct {
		ChallengeID string `json:"challenge_id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	body := `{"challenge_id":"` + resp.ChallengeID + `","code":"` + codes[0] + `"}`
	rr = env.do(t, http.MethodPost, mfaLoginRecoveryPath, body, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Error("验证通过后应下发会话 Cookie")
	}

	// 恢复码一次性：同一个码不能再用。
	rr = env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"password123"}`, "")
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	body = `{"challenge_id":"` + resp.ChallengeID + `","code":"` + codes[0] + `"}`
	rr = env.do(t, http.MethodPost, mfaLoginRecoveryPath, body, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("用过的恢复码应返回 401，实际 %d", rr.Code)
	}
}

// TestOTPSetupAndConfirm 启用流程：生成密钥 → 确认 → 返回恢复码。
func TestOTPSetupAndConfirm(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	cookie := env.sessionFor(t, userID)

	rr := env.do(t, http.MethodPost, mfaOTPSetupPath,
		`{"current_password":"password123"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var setup struct {
		Secret string `json:"secret"`
		URI    string `json:"provisioning_uri"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &setup); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.URI, "otpauth://totp/") {
		t.Fatalf("应返回密钥与 otpauth URI：%+v", setup)
	}

	// 还没确认，账号不算启用。
	var enabled bool
	if err := env.pool.QueryRow(t.Context(),
		`SELECT otp_enabled FROM users WHERE id = $1`, userID).Scan(&enabled); err != nil {
		t.Fatalf("查询启用状态失败：%v", err)
	}
	if enabled {
		t.Fatal("确认前不应视为已启用")
	}

	code, err := auth.TOTPCode(setup.Secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	rr = env.do(t, http.MethodPost, mfaOTPConfirmPath, `{"code":"`+code+`"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var confirmed struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &confirmed); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(confirmed.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("应返回 %d 组恢复码，实际 %d", auth.RecoveryCodeCount, len(confirmed.RecoveryCodes))
	}

	if err := env.pool.QueryRow(t.Context(),
		`SELECT otp_enabled FROM users WHERE id = $1`, userID).Scan(&enabled); err != nil {
		t.Fatalf("查询启用状态失败：%v", err)
	}
	if !enabled {
		t.Fatal("确认后应视为已启用")
	}

	var count int
	if err := env.pool.QueryRow(t.Context(),
		`SELECT COUNT(*) FROM user_recovery_codes WHERE user_id = $1 AND used_at IS NULL`, userID).
		Scan(&count); err != nil {
		t.Fatalf("查询恢复码失败：%v", err)
	}
	if count != auth.RecoveryCodeCount {
		t.Fatalf("库里应有 %d 组恢复码，实际 %d", auth.RecoveryCodeCount, count)
	}
}

// TestOTPSetupRequiresCurrentPassword 启用 TOTP 要当前密码。
func TestOTPSetupRequiresCurrentPassword(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	cookie := env.sessionFor(t, userID)

	rr := env.do(t, http.MethodPost, mfaOTPSetupPath, `{"current_password":"wrong-password"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误应返回 401，实际 %d", rr.Code)
	}
}

// TestOTPDisableRequiresPasswordAndCode 停用要密码 + 验证码。
func TestOTPDisableRequiresPasswordAndCode(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	secret := env.enableOTP(t, userID)
	cookie := env.sessionFor(t, userID)

	// 密码错 → 拒绝。
	rr := env.do(t, http.MethodPost, mfaOTPDisablePath,
		`{"current_password":"wrong-password","code":"000000"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误应返回 401，实际 %d", rr.Code)
	}

	// 密码对、验证码错 → 拒绝。
	rr = env.do(t, http.MethodPost, mfaOTPDisablePath,
		`{"current_password":"password123","code":"000000"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("验证码错误应返回 401，实际 %d", rr.Code)
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	rr = env.do(t, http.MethodPost, mfaOTPDisablePath,
		`{"current_password":"password123","code":"`+code+`"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}

	var enabled bool
	var secretLen int
	if err := env.pool.QueryRow(t.Context(),
		`SELECT otp_enabled, COALESCE(LENGTH(otp_secret_encrypted), 0) FROM users WHERE id = $1`, userID).
		Scan(&enabled, &secretLen); err != nil {
		t.Fatalf("查询启用状态失败：%v", err)
	}
	if enabled {
		t.Error("停用后 otp_enabled 应为 FALSE")
	}
	if secretLen != 0 {
		t.Error("停用后应清空密钥")
	}
}

// TestRecoveryRegenerateRequiresSecondFactor 重新生成恢复码要过第二因子。
func TestRecoveryRegenerateRequiresSecondFactor(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	secret := env.enableOTP(t, userID)
	env.addRecoveryCodes(t, userID, 1)
	cookie := env.sessionFor(t, userID)

	// 少了第二因子 → 拒绝。
	rr := env.do(t, http.MethodPost, mfaRecoveryRegenPath,
		`{"current_password":"password123"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("缺少第二因子应返回 401，实际 %d", rr.Code)
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	rr = env.do(t, http.MethodPost, mfaRecoveryRegenPath,
		`{"current_password":"password123","code":"`+code+`"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var resp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.RecoveryCodes) != auth.RecoveryCodeCount {
		t.Fatalf("应返回 %d 组恢复码，实际 %d", auth.RecoveryCodeCount, len(resp.RecoveryCodes))
	}
}

// TestChangePasswordRequiresSecondFactor 启用 TOTP 后改密要第二因子。
func TestChangePasswordRequiresSecondFactor(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	secret := env.enableOTP(t, userID)
	cookie := env.sessionFor(t, userID)

	rr := env.do(t, http.MethodPost, mfaPasswordPath,
		`{"current_password":"password123","new_password":"newpassword123"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("缺少第二因子应返回 401，实际 %d", rr.Code)
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	rr = env.do(t, http.MethodPost, mfaPasswordPath,
		`{"current_password":"password123","new_password":"newpassword123","code":"`+code+`"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
}

// TestProfileUpdateRequiresCurrentPassword 修改资料要当前密码。
func TestProfileUpdateRequiresCurrentPassword(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	cookie := env.sessionFor(t, userID)

	rr := env.do(t, http.MethodPatch, mfaProfilePath,
		`{"display_name":"新名字","current_password":"wrong-password"}`, cookie)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("密码错误应返回 401，实际 %d", rr.Code)
	}

	rr = env.do(t, http.MethodPatch, mfaProfilePath,
		`{"display_name":"新名字","current_password":"password123"}`, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
}

// TestProfileFactorsReportsState 因子状态视图。
func TestProfileFactorsReportsState(t *testing.T) {
	env := newMFAEnv(t)
	userID := env.createUser(t, "admin", "password123")
	cookie := env.sessionFor(t, userID)

	rr := env.do(t, http.MethodGet, mfaFactorsPath, "", cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（%s）", rr.Code, rr.Body.String())
	}
	var view factorsView
	if err := json.Unmarshal(rr.Body.Bytes(), &view); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if view.OTPEnabled {
		t.Error("未启用时 otp_enabled 应为 false")
	}
	if view.RecoveryRemaining != 0 {
		t.Errorf("剩余恢复码应为 0，实际 %d", view.RecoveryRemaining)
	}

	env.enableOTP(t, userID)
	env.addRecoveryCodes(t, userID, 1)
	rr = env.do(t, http.MethodGet, mfaFactorsPath, "", cookie)
	if err := json.Unmarshal(rr.Body.Bytes(), &view); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !view.OTPEnabled {
		t.Error("启用后 otp_enabled 应为 true")
	}
	if view.RecoveryRemaining != auth.RecoveryCodeCount {
		t.Errorf("剩余恢复码应为 %d，实际 %d", auth.RecoveryCodeCount, view.RecoveryRemaining)
	}
}

// TestLoginRejectsWrongPassword 密码错误仍是 401。
func TestLoginRejectsWrongPassword(t *testing.T) {
	env := newMFAEnv(t)
	env.createUser(t, "admin", "password123")

	rr := env.do(t, http.MethodPost, mfaLoginPath,
		`{"username":"admin","password":"wrong-password"}`, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("状态码应为 401，实际 %d", rr.Code)
	}
	if len(rr.Result().Cookies()) != 0 {
		t.Error("登录失败不应下发会话 Cookie")
	}
}
