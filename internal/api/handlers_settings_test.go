// 本文件是系统设置接口（GET/PATCH /api/v1/settings、POST /api/v1/settings/test）的测试。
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
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// 设置接口在测试里的路径。
const (
	settingsTestPath      = "/api/v1/settings"
	settingsTestProbePath = "/api/v1/settings/test"
)

// settingsEnv 是设置接口的测试环境。
type settingsEnv struct {
	pool   *pgxpool.Pool
	server *server
	router *gin.Engine
	// cookie 是已登录会话的 Cookie 值。
	cookie string
	// settings 是设置服务（测试里直接读库校验写入结果）。
	settings *settings.Service
}

// newSettingsEnv 建立测试环境：独立 schema、执行迁移、创建管理员与路由。
func newSettingsEnv(t *testing.T) *settingsEnv {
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
		EmbeddingDim:        3,
		EmbeddingTimeout:    2 * time.Second,
		RerankTimeout:       3 * time.Second,
		ETLSyncInterval:     24 * time.Hour,
	}

	settingsSvc := settings.New(pool, []byte("0123456789abcdef0123456789abcdef"))

	s := &server{
		deps: Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Settings: settingsSvc,
		},
		limiter: auth.NewLimiter(pool),
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET(settingsTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleListSettings)
	r.PATCH(settingsTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleUpdateSettings)
	r.POST(settingsTestProbePath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleTestSettings)

	env := &settingsEnv{pool: pool, server: s, router: r, settings: settingsSvc}
	env.cookie = env.login(t, "admin")
	return env
}

// login 创建一个管理员并建立会话，返回会话 Cookie 值。
func (e *settingsEnv) login(t *testing.T, username string) string {
	t.Helper()

	var userID uuid.UUID
	if err := e.pool.QueryRow(t.Context(),
		`INSERT INTO users (username, password_hash, role, is_active)
		 VALUES ($1, $2, 'admin', TRUE) RETURNING id`,
		username, "test-only-hash").Scan(&userID); err != nil {
		t.Fatalf("创建用户失败：%v", err)
	}

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), userID, "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// request 发起一次请求；body 为空字符串表示没有请求体。
func (e *settingsEnv) request(t *testing.T, method, path, body string, withCookie bool) *httptest.ResponseRecorder {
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

// TestListSettingsReturnsCatalog 应当返回设置目录，含非敏感项的生效值。
func TestListSettingsReturnsCatalog(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodGet, settingsTestPath, "", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp settingsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.Items) == 0 {
		t.Fatal("设置目录为空")
	}

	byKey := map[string]settingsItemView{}
	for _, item := range resp.Items {
		byKey[item.Key] = item
	}
	if _, ok := byKey[settings.KeyEmbeddingBaseURL]; !ok {
		t.Fatal("缺少向量服务地址设置项")
	}
	if item := byKey[settings.KeyEmbeddingDim]; !item.ReadOnly {
		t.Fatal("向量维度应当只读")
	}
	if item := byKey[settings.KeyETLSyncInterval]; item.Value != "24h0m0s" {
		t.Fatalf("期望抓取周期回落到环境变量默认值 24h0m0s，实际 %q", item.Value)
	}
}

// TestListSettingsRequiresSession 未登录时应当 401。
func TestListSettingsRequiresSession(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodGet, settingsTestPath, "", false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d", rr.Code)
	}
}

// TestUpdateSettingsStoresValue 更新后应当落库并可读回。
func TestUpdateSettingsStoresValue(t *testing.T) {
	env := newSettingsEnv(t)

	body := `{"values":{"embedding.base_url":"http://127.0.0.1:9999","etl.sync_interval":"6h"}}`
	rr := env.request(t, http.MethodPatch, settingsTestPath, body, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	value, ok, err := env.settings.Get(t.Context(), settings.KeyEmbeddingBaseURL)
	if err != nil || !ok {
		t.Fatalf("读取设置失败：%v（存在=%v）", err, ok)
	}
	if value != "http://127.0.0.1:9999" {
		t.Fatalf("期望写入地址，实际 %v", value)
	}

	interval, _, err := env.settings.Get(t.Context(), settings.KeyETLSyncInterval)
	if err != nil {
		t.Fatalf("读取抓取周期失败：%v", err)
	}
	if interval != "6h" {
		t.Fatalf("期望写入 6h，实际 %v", interval)
	}
}

// TestUpdateSettingsSecretStoredEncrypted 敏感项应当加密存储，且不回显明文。
func TestUpdateSettingsSecretStoredEncrypted(t *testing.T) {
	env := newSettingsEnv(t)

	body := `{"values":{"embedding.api_key":"super-secret-key"}}`
	rr := env.request(t, http.MethodPatch, settingsTestPath, body, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var raw []byte
	if err := env.pool.QueryRow(t.Context(),
		`SELECT value FROM system_settings WHERE key = $1`, settings.KeyEmbeddingAPIKey).Scan(&raw); err != nil {
		t.Fatalf("读取库中设置失败：%v", err)
	}
	if strings.Contains(string(raw), "super-secret-key") {
		t.Fatal("敏感项以明文入库")
	}

	rr = env.request(t, http.MethodGet, settingsTestPath, "", true)
	if strings.Contains(rr.Body.String(), "super-secret-key") {
		t.Fatal("接口回显了敏感项明文")
	}
	if !strings.Contains(rr.Body.String(), `"configured":true`) {
		t.Fatalf("期望回显已配置标记：%s", rr.Body.String())
	}
}

// TestUpdateSettingsRejectsUnknownKey 未知设置项应当 400。
func TestUpdateSettingsRejectsUnknownKey(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPatch, settingsTestPath, `{"values":{"no.such.key":"x"}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rr.Code)
	}
}

// TestUpdateSettingsRejectsReadOnlyKey 只读设置项应当 400。
func TestUpdateSettingsRejectsReadOnlyKey(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPatch, settingsTestPath, `{"values":{"embedding.dim":512}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rr.Code)
	}
}

// TestUpdateSettingsRejectsInvalidDuration 非法时长应当 400。
func TestUpdateSettingsRejectsInvalidDuration(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPatch, settingsTestPath, `{"values":{"etl.sync_interval":"六小时"}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rr.Code)
	}
}

// TestUpdateSettingsClearsValue 传 null 应当清除库中设置，回到环境变量口径。
func TestUpdateSettingsClearsValue(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPatch, settingsTestPath, `{"values":{"etl.user_agent":"custom-ua"}}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", rr.Code)
	}

	rr = env.request(t, http.MethodPatch, settingsTestPath, `{"values":{"etl.user_agent":null}}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", rr.Code)
	}

	_, ok, err := env.settings.Get(t.Context(), settings.KeyETLUserAgent)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok {
		t.Fatal("清除后设置项仍存在")
	}
}

// TestTestSettingsEmbedding 应当真的向向量服务发一次请求并报告维度。
func TestTestSettingsEmbedding(t *testing.T) {
	env := newSettingsEnv(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[0.1,0.2,0.3]}]}`))
	}))
	defer upstream.Close()

	body := `{"values":{"embedding.base_url":"` + upstream.URL + `","embedding.model":"test-model"}}`
	rr := env.request(t, http.MethodPatch, settingsTestPath, body, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	rr = env.request(t, http.MethodPost, settingsTestProbePath, `{"target":"embedding"}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp settingsTestResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !resp.OK {
		t.Fatalf("期望连通成功，实际失败：%s", resp.Message)
	}
	if !strings.Contains(resp.Detail, "3 维") {
		t.Fatalf("期望回显维度，实际 %q", resp.Detail)
	}
}

// TestTestSettingsEmbeddingNotConfigured 未配置向量服务时应当 400。
func TestTestSettingsEmbeddingNotConfigured(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPost, settingsTestProbePath, `{"target":"embedding"}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestTestSettingsRerank 应当真的向重排服务发一次请求。
func TestTestSettingsRerank(t *testing.T) {
	env := newSettingsEnv(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/rerank" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"index":0,"relevance_score":0.9}]}`))
	}))
	defer upstream.Close()

	body := `{"values":{"rerank.base_url":"` + upstream.URL + `","rerank.model":"test-rerank"}}`
	rr := env.request(t, http.MethodPatch, settingsTestPath, body, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	rr = env.request(t, http.MethodPost, settingsTestProbePath, `{"target":"rerank"}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}

	var resp settingsTestResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !resp.OK {
		t.Fatalf("期望连通成功，实际失败：%s", resp.Message)
	}
}

// TestTestSettingsRejectsUnknownTarget 未知测试目标应当 400。
func TestTestSettingsRejectsUnknownTarget(t *testing.T) {
	env := newSettingsEnv(t)

	rr := env.request(t, http.MethodPost, settingsTestProbePath, `{"target":"nope"}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d", rr.Code)
	}
}
