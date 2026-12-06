// 本文件是合规导出接口（POST /api/v1/export、/api/v1/export/templates）的测试。
//
// 测试自建 gin 引擎并注册路由（与生产路由一致地挂上 requireAuth、
// mustChangePasswordGuard 与 requireAdmin），server 是包内私有类型，
// 测试与被测代码同包。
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

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/export"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// 导出接口在测试里的路径。
const (
	// testEncKeyLocal 是测试用的 32 字节 AES-GCM 密钥（包内测试无法引用外部测试包的常量）。
	testEncKeyLocal        = "0123456789abcdef0123456789abcdef"
	exportTestPath         = "/api/v1/export"
	exportTemplatesPath    = "/api/v1/export/templates"
	exportTemplateItemPath = "/api/v1/export/templates/:id"
)

// exportEnv 是导出接口的测试环境。
type exportEnv struct {
	pool   *pgxpool.Pool
	server *server
	router *gin.Engine
	// cookie 是已登录会话的 Cookie 值。
	cookie string
}

// newExportEnv 建立测试环境：独立 schema、执行迁移、创建管理员与路由。
func newExportEnv(t *testing.T) *exportEnv {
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

	settingsSvc := settings.New(pool, []byte(testEncKeyLocal))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}

	s := &server{
		deps: Deps{
			Pool:        pool,
			Cfg:         cfg,
			Sessions:    auth.NewSessionManager(pool, cfg.SessionTTL),
			Settings:    settingsSvc,
			ExportStore: export.NewStore(pool),
		},
		limiter: auth.NewLimiter(pool, settingsSvc),
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST(exportTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleExport)
	r.GET(exportTemplatesPath, s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleListExportTemplates)
	r.POST(exportTemplatesPath, s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleCreateExportTemplate)
	r.DELETE(exportTemplateItemPath, s.requireAuth(), s.mustChangePasswordGuard(), s.requireAdmin(), s.handleDeleteExportTemplate)

	env := &exportEnv{pool: pool, server: s, router: r}
	env.cookie = env.login(t, "admin")
	return env
}

// login 建立一个登录会话，返回会话 Cookie 值。
//
// 单用户模式下没有用户表：会话不绑定用户，直接创建即可。
func (e *exportEnv) login(t *testing.T, _ string) string {
	t.Helper()

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// request 发起一次请求；body 为空字符串表示没有请求体。
func (e *exportEnv) request(t *testing.T, method, path, body string, withCookie bool) *httptest.ResponseRecorder {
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

// seedVulnerability 插入一条漏洞记录，返回公开编号。
func (e *exportEnv) seedVulnerability(t *testing.T, primaryID, severity string) string {
	t.Helper()
	if _, err := e.pool.Exec(t.Context(),
		`INSERT INTO vulnerabilities (primary_id, title, severity, status, published_at, vuln_type)
		 VALUES ($1, $2, $3, 'active', NOW(), '远程代码执行')`,
		primaryID, "示例漏洞 "+primaryID, severity); err != nil {
		t.Fatalf("插入漏洞失败：%v", err)
	}
	return primaryID
}

// TestExportRequiresSession 未登录不得导出。
func TestExportRequiresSession(t *testing.T) {
	env := newExportEnv(t)

	rr := env.request(t, http.MethodPost, exportTestPath, `{}`, false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d：%s", rr.Code, rr.Body.String())
	}

	rr = env.request(t, http.MethodGet, exportTemplatesPath, "", false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望 401，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestExportReturnsCSV 导出返回 CSV 文件（带 BOM 与表头）。
func TestExportReturnsCSV(t *testing.T) {
	env := newExportEnv(t)
	env.seedVulnerability(t, "CVE-2024-0001", "critical")

	rr := env.request(t, http.MethodPost, exportTestPath, `{}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("Content-Type 不对：%q", ct)
	}
	if cd := rr.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("Content-Disposition 不对：%q", cd)
	}

	body := rr.Body.Bytes()
	if len(body) < 3 || !bytes.Equal(body[:3], []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("CSV 缺少 UTF-8 BOM")
	}
	text := string(body[3:])
	if !strings.Contains(text, "漏洞编号") {
		t.Fatalf("CSV 缺少表头：%s", text)
	}
	if !strings.Contains(text, "CVE-2024-0001") {
		t.Fatalf("CSV 缺少数据行：%s", text)
	}
}

// TestExportUsesColumnMapping 请求给的字段映射决定列。
func TestExportUsesColumnMapping(t *testing.T) {
	env := newExportEnv(t)
	env.seedVulnerability(t, "CVE-2024-0002", "low")

	rr := env.request(t, http.MethodPost, exportTestPath,
		`{"columns":{"等级":"severity","标题":"title"}}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}
	text := string(rr.Body.Bytes()[3:])
	// 列顺序按目标列名的字节序排定（不是拼音序）：标 < 漏 < 等。
	if !strings.Contains(text, "标题,等级") {
		t.Fatalf("表头应按映射输出：%s", text)
	}
	if !strings.Contains(text, "low") {
		t.Fatalf("缺少数据行：%s", text)
	}
}

// TestExportFiltersBySeverity 等级筛选要生效。
func TestExportFiltersBySeverity(t *testing.T) {
	env := newExportEnv(t)
	env.seedVulnerability(t, "CVE-2024-0003", "critical")
	env.seedVulnerability(t, "CVE-2024-0004", "low")

	rr := env.request(t, http.MethodPost, exportTestPath, `{"severities":["critical"]}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}
	text := string(rr.Body.Bytes()[3:])
	if !strings.Contains(text, "CVE-2024-0003") {
		t.Fatalf("应包含 critical 记录：%s", text)
	}
	if strings.Contains(text, "CVE-2024-0004") {
		t.Fatalf("不应包含 low 记录：%s", text)
	}
}

// TestExportRejectsInvalidParams 非法参数要 400。
func TestExportRejectsInvalidParams(t *testing.T) {
	env := newExportEnv(t)

	cases := []string{
		`{"published_from":"不是时间"}`,
		`{"published_to":"不是时间"}`,
		`{"columns":{"列":"not_a_field"}}`,
		`{"columns":{}}`,
	}
	for _, body := range cases {
		rr := env.request(t, http.MethodPost, exportTestPath, body, true)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
		}
	}
}

// TestExportTemplateLifecycle 模板的建、查、删。
func TestExportTemplateLifecycle(t *testing.T) {
	env := newExportEnv(t)

	rr := env.request(t, http.MethodPost, exportTemplatesPath,
		`{"name":"标准清单","format":"csv","columns":{"漏洞编号":"public_id","等级":"severity"}}`, true)
	if rr.Code != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d：%s", rr.Code, rr.Body.String())
	}
	var created exportTemplateResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if created.Template.Name != "标准清单" {
		t.Fatalf("模板名不对：%+v", created.Template)
	}

	rr = env.request(t, http.MethodGet, exportTemplatesPath, "", true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}
	var list exportTemplatesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("期望 1 个模板，实际 %d", len(list.Items))
	}

	// 导出时引用模板：列由模板决定。
	rr = env.request(t, http.MethodPost, exportTestPath,
		`{"template_id":"`+created.Template.ID.String()+`"}`, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d：%s", rr.Code, rr.Body.String())
	}
	text := string(rr.Body.Bytes()[3:])
	if !strings.Contains(text, "漏洞编号,等级") {
		t.Fatalf("导出未使用模板列：%s", text)
	}

	rr = env.request(t, http.MethodDelete, exportTemplatesPath+"/"+created.Template.ID.String(), "", true)
	if rr.Code != http.StatusNoContent {
		t.Fatalf("期望 204，实际 %d：%s", rr.Code, rr.Body.String())
	}

	rr = env.request(t, http.MethodDelete, exportTemplatesPath+"/"+created.Template.ID.String(), "", true)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("重复删除期望 404，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestExportTemplateRejectsInvalid 新建模板时非法映射要 400。
func TestExportTemplateRejectsInvalid(t *testing.T) {
	env := newExportEnv(t)

	rr := env.request(t, http.MethodPost, exportTemplatesPath,
		`{"name":"坏模板","format":"csv","columns":{"列":"not_a_field"}}`, true)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("期望 400，实际 %d：%s", rr.Code, rr.Body.String())
	}
}

// TestExportTemplateDuplicateName 同名模板要 409。
func TestExportTemplateDuplicateName(t *testing.T) {
	env := newExportEnv(t)

	body := `{"name":"同名","format":"csv","columns":{"漏洞编号":"public_id"}}`
	if rr := env.request(t, http.MethodPost, exportTemplatesPath, body, true); rr.Code != http.StatusCreated {
		t.Fatalf("期望 201，实际 %d：%s", rr.Code, rr.Body.String())
	}
	rr := env.request(t, http.MethodPost, exportTemplatesPath, body, true)
	if rr.Code != http.StatusConflict {
		t.Fatalf("期望 409，实际 %d：%s", rr.Code, rr.Body.String())
	}
}
