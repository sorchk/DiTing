// 本文件是 internal/api 的共享测试夹具。
//
// 单用户模式：没有 users 表、没有角色、没有用户 ID。
// 账号状态统一写在 system_settings 的 auth.* 键上，
// 因此夹具只需要「建库 → 迁移 → 设置服务 → 路由 → 登录」这四步。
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

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

const (
	// testOrigin 是测试用的公开地址，CSRF 校验会比对它。
	testOrigin = "http://localhost:9191"
	// testSetupToken 是测试用的初始化令牌。
	testSetupToken = "test-setup-token"
	// testPassword / testNewPassword 是测试用口令。
	testPassword    = "test-password-123"
	testNewPassword = "test-password-456"
)

// testEncKey 是设置服务加密密钥，必须 32 字节。
var testEncKey = []byte("0123456789abcdef0123456789abcdef")

// newTestPool 建一个只属于本次测试的数据库连接池（独立 schema + 迁移）。
func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(t.Context(), pool); err != nil {
		t.Fatalf("执行数据库迁移失败：%v", err)
	}
	return pool
}

// newTestCfg 返回测试用配置。
func newTestCfg() *config.Config {
	return &config.Config{
		PublicOrigin:        testOrigin,
		SessionCookieSecure: false,
		SessionTTL:          time.Hour,
		SetupToken:          testSetupToken,
	}
}

// newTestSettings 返回设置服务，并保证目录元数据已落库。
func newTestSettings(t *testing.T, pool *pgxpool.Pool) *settings.Service {
	t.Helper()
	svc := settings.New(pool, testEncKey)
	if err := svc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置目录失败：%v", err)
	}
	return svc
}

// testAccount 描述一个单用户账号在设置表里的初始状态。
type testAccount struct {
	// Username 为账号显示名，空表示使用默认的 "DiTing"。
	Username string
	// Password 为明文口令，会被哈希后写入 auth.password_hash。
	Password string
	// MustChangePassword 为 true 时账号处于「必须改密」状态。
	MustChangePassword bool
	// OTPEnabled 为 true 时表示已启用 TOTP。
	OTPEnabled bool
	// OTPSecret 为 TOTP 密钥（明文），写入时按密文信封存储。
	OTPSecret string
	// RecoveryCodes 为恢复码列表，只写哈希。
	RecoveryCodes []auth.RecoveryCode
}

// seedTestAccount 把账号状态写入 system_settings。
func seedTestAccount(t *testing.T, svc *settings.Service, account testAccount) {
	t.Helper()
	ctx := t.Context()

	username := account.Username
	if username == "" {
		username = "DiTing"
	}
	if err := svc.Set(ctx, settings.KeyAuthUsername, username, false); err != nil {
		t.Fatalf("写入 auth.username 失败：%v", err)
	}
	if account.Password != "" {
		hash, err := auth.HashPassword(account.Password)
		if err != nil {
			t.Fatalf("计算口令哈希失败：%v", err)
		}
		if err := svc.Set(ctx, settings.KeyAuthPasswordHash, hash, false); err != nil {
			t.Fatalf("写入 auth.password_hash 失败：%v", err)
		}
	}
	if err := svc.Set(ctx, settings.KeyAuthMustChangePassword, account.MustChangePassword, false); err != nil {
		t.Fatalf("写入 auth.must_change_password 失败：%v", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthFailedLoginAttempts, 0, false); err != nil {
		t.Fatalf("写入 auth.failed_login_attempts 失败：%v", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthLockedUntil, "", false); err != nil {
		t.Fatalf("写入 auth.locked_until 失败：%v", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthLastLoginAt, time.Now().UTC().Format(time.RFC3339), false); err != nil {
		t.Fatalf("写入 auth.last_login_at 失败：%v", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthPasswordUpdatedAt, time.Now().UTC().Format(time.RFC3339), false); err != nil {
		t.Fatalf("写入 auth.password_updated_at 失败：%v", err)
	}
	if err := svc.Set(ctx, settings.KeyAuthOTPEnabled, account.OTPEnabled, false); err != nil {
		t.Fatalf("写入 auth.otp_enabled 失败：%v", err)
	}
	if account.OTPSecret != "" {
		if err := svc.Set(ctx, settings.KeyAuthOTPSecret, account.OTPSecret, true); err != nil {
			t.Fatalf("写入 auth.otp_secret 失败：%v", err)
		}
	}
	if account.RecoveryCodes != nil {
		if err := svc.Set(ctx, settings.KeyAuthRecoveryCodes, account.RecoveryCodes, false); err != nil {
			t.Fatalf("写入 auth.recovery_codes 失败：%v", err)
		}
	}
}

// newTestSession 直接建一个会话，返回会话令牌。
//
// 用于那些只关心「有会话」而不关心登录流程的接口测试。
func newTestSession(t *testing.T, pool *pgxpool.Pool, svc *settings.Service) string {
	t.Helper()
	seedTestAccount(t, svc, testAccount{Password: testPassword})
	token, err := auth.NewSessionManager(pool, time.Hour).Create(t.Context(), "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// singleUserEnv 是单用户模式的测试环境：生产路由 + 真实设置服务。
type singleUserEnv struct {
	pool     *pgxpool.Pool
	cfg      *config.Config
	settings *settings.Service
	router   *gin.Engine
	cookie   string
}

// newSingleUserEnv 建一个走生产路由的单用户测试环境。
func newSingleUserEnv(t *testing.T) *singleUserEnv {
	t.Helper()
	pool := newTestPool(t)
	cfg := newTestCfg()
	svc := newTestSettings(t, pool)

	gin.SetMode(gin.TestMode)
	router := NewRouter(Deps{
		Pool:     pool,
		Cfg:      cfg,
		Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
		Audit:    audit.New(pool),
		Settings: svc,
	})

	return &singleUserEnv{pool: pool, cfg: cfg, settings: svc, router: router}
}

// do 发起一次不带会话的请求。
func (e *singleUserEnv) do(t *testing.T, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return e.doWith(t, method, path, body, "")
}

// doWith 发起一次请求，可选带上会话 Cookie。
func (e *singleUserEnv) doWith(t *testing.T, method, path string, body any, cookie string) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("序列化请求体失败：%v", err)
		}
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DiTing-Request", "1")
	req.Header.Set("Origin", testOrigin)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
	}

	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// login 用口令登录，成功后把会话 Cookie 存进环境并返回。
func (e *singleUserEnv) login(t *testing.T, password string) string {
	t.Helper()
	rr := e.doWith(t, http.MethodPost, "/api/v1/auth/login", map[string]any{"password": password}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	cookie := cookieFrom(rr)
	if cookie == "" {
		t.Fatalf("登录响应里没有会话 Cookie：%s", rr.Body.String())
	}
	e.cookie = cookie
	return cookie
}

// loginWithOTP 走完「密码 + 动态口令」两步登录，返回会话 Cookie 值。
//
// 账号已启用动态口令时，登录接口不会直接下发会话，
// 必须先用动态口令把 challenge 换成会话。
func (e *singleUserEnv) loginWithOTP(t *testing.T, password, secret string) string {
	t.Helper()

	rr := e.doWith(t, http.MethodPost, "/api/v1/auth/login",
		map[string]any{"password": password}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var body struct {
		ChallengeID string `json:"challenge_id"`
	}
	decodeJSONBody(t, rr, &body)
	if body.ChallengeID == "" {
		t.Fatalf("登录响应里缺少 challenge_id：%s", rr.Body.String())
	}

	code, err := auth.TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("生成动态口令失败：%v", err)
	}
	rr = e.doWith(t, http.MethodPost, "/api/v1/auth/login/otp",
		map[string]any{"challenge_id": body.ChallengeID, "code": code}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("二次因子登录期望 200，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	return cookieFrom(rr)
}

// setupAndLogin 走「初始化 → 登录」流程，返回会话 Cookie。
func (e *singleUserEnv) setupAndLogin(t *testing.T, password string) string {
	t.Helper()
	rr := e.doWith(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        password,
		"display_name":    "DiTing",
		"bootstrap_token": testSetupToken,
	}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	// 初始化后账号处于「必须改密」状态，这里放行以便访问其它接口。
	if err := e.settings.Set(t.Context(), settings.KeyAuthMustChangePassword, false, false); err != nil {
		t.Fatalf("写入 auth.must_change_password 失败：%v", err)
	}
	return e.login(t, password)
}

// cookieFrom 从响应里取出会话 Cookie 的值。
func cookieFrom(rr *httptest.ResponseRecorder) string {
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c.Value
		}
	}
	return ""
}

// decodeJSONBody 解析响应体。
func decodeJSONBody(t *testing.T, rr *httptest.ResponseRecorder, target any) {
	t.Helper()
	if err := json.Unmarshal(rr.Body.Bytes(), target); err != nil {
		t.Fatalf("解析响应体失败：%v，响应体 %s", err, rr.Body.String())
	}
}

// errorCodeOf 取响应里的错误码字段（响应体形如 {"error":{"code":"...","message":"..."}}）。
func errorCodeOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeJSONBody(t, rr, &payload)
	return payload.Error.Code
}

// errorMessageOf 取响应里的错误信息字段。
func errorMessageOf(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	decodeJSONBody(t, rr, &payload)
	return payload.Error.Message
}

// trimSetupToken 去掉令牌首尾空白，便于比较。
func trimSetupToken(token string) string {
	return strings.TrimSpace(token)
}
