// 本文件是漏洞检索接口 POST /api/v1/vulnerabilities/search 的测试。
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
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// 检索接口在测试里的路径。
const searchTestPath = "/api/v1/vulnerabilities/search"

// searchEnv 是检索接口的测试环境。
type searchEnv struct {
	pool   *pgxpool.Pool
	server *server
	router *gin.Engine
	// cookie 是已登录会话的 Cookie 值。
	cookie string
}

// newSearchEnv 建立测试环境：独立 schema、执行迁移、创建登录用户与路由。
func newSearchEnv(t *testing.T) *searchEnv {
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

	settingsSvc := settings.New(pool, []byte("0123456789abcdef0123456789abcdef"))
	if err := settingsSvc.EnsureCatalog(t.Context()); err != nil {
		t.Fatalf("初始化设置元数据失败：%v", err)
	}
	// 单用户模式：设置密码哈希后系统才「已初始化」，登录态才可建立。
	if err := settingsSvc.Set(t.Context(), settings.KeyAuthPasswordHash, "test-only-hash", false); err != nil {
		t.Fatalf("写入密码哈希失败：%v", err)
	}
	if err := settingsSvc.Set(t.Context(), settings.KeyAuthUsername, "DiTing", false); err != nil {
		t.Fatalf("写入显示名失败：%v", err)
	}

	s := &server{
		deps: Deps{
			Pool:     pool,
			Cfg:      cfg,
			Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
			Settings: settingsSvc,
		},
		limiter: auth.NewLimiter(pool, settingsSvc),
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	// 与生产路由保持一致：需要登录，且「必须改密」的用户不得访问。
	r.POST(searchTestPath, s.requireAuth(), s.mustChangePasswordGuard(), s.handleSearch)

	env := &searchEnv{pool: pool, server: s, router: r}
	env.cookie = env.login(t, "admin")
	return env
}

// login 建立一个登录会话，返回会话 Cookie 值。
//
// 单用户模式下没有用户表：会话不绑定用户，直接创建即可。
func (e *searchEnv) login(t *testing.T, _ string) string {
	t.Helper()

	token, err := auth.NewSessionManager(e.pool, time.Hour).
		Create(t.Context(), "password", "127.0.0.1", "test-agent")
	if err != nil {
		t.Fatalf("创建会话失败：%v", err)
	}
	return token
}

// do 发起一次检索请求；body 为空字符串表示没有请求体。
func (e *searchEnv) do(t *testing.T, path, body string, withCookie bool) *httptest.ResponseRecorder {
	t.Helper()

	var reader *bytes.Reader
	if body == "" {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader([]byte(body))
	}

	req := httptest.NewRequest(http.MethodPost, path, reader)
	req.Header.Set("Content-Type", "application/json")
	if withCookie {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: e.cookie})
	}

	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// search 发起一次带会话的检索请求，body 为 JSON 文本。
func (e *searchEnv) search(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return e.do(t, path, body, true)
}

// searchErrorCode 取出统一错误体里的错误码。
func searchErrorCode(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析响应体失败：%v（响应体：%s）", err, rr.Body.String())
	}
	return body.Error.Code
}

// searchErrorMessage 取出统一错误体里的错误文案。
func searchErrorMessage(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析响应体失败：%v（响应体：%s）", err, rr.Body.String())
	}
	return body.Error.Message
}

// decodeSearchResponse 解析检索响应体。
func decodeSearchResponse(t *testing.T, rr *httptest.ResponseRecorder) searchResponse {
	t.Helper()
	var resp searchResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析检索响应失败：%v（响应体：%s）", err, rr.Body.String())
	}
	return resp
}

// searchFixture 是写入一条漏洞（含来源与受影响产品）所需的最小数据集。
type searchFixture struct {
	PrimaryID           string
	Title               string
	Description         string
	Severity            string
	CVSS                *float64
	Published           *time.Time
	Status              string
	Vendor              string
	Product             string
	RangeKind           string
	VersionFrom         string
	VersionTo           string
	VersionEndInclusive bool
	VersionRangeRaw     string
	// WithSource 为真时写入一条来源记录。
	WithSource bool
	// RefURLs 写入漏洞的参考链接（详情页地址）。
	RefURLs []string
	// ExtraSources 追加的来源记录（来源名 + 源内编号）。
	ExtraSources [][2]string
}

// seedSearchFixture 写入一条漏洞 + 受影响产品（可选来源记录）。
func seedSearchFixture(t *testing.T, pool *pgxpool.Pool, f searchFixture) {
	t.Helper()

	if f.Severity == "" {
		f.Severity = "medium"
	}
	if f.Status == "" {
		f.Status = "active"
	}
	if f.Vendor == "" {
		f.Vendor = "f5"
	}
	if f.Product == "" {
		f.Product = "nginx"
	}
	if f.RangeKind == "" {
		f.RangeKind = "semver"
	}
	if f.VersionRangeRaw == "" {
		f.VersionRangeRaw = "unspecified"
	}

	var vulnID string
	err := pool.QueryRow(t.Context(),
		`INSERT INTO vulnerabilities (primary_id, title, description, severity,
			cvss_v3_score, published_at, status, vuln_type)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
		f.PrimaryID, f.Title, f.Description, f.Severity, f.CVSS, f.Published,
		f.Status, "CWE-79").Scan(&vulnID)
	if err != nil {
		t.Fatalf("写入漏洞失败：%v", err)
	}

	if f.WithSource {
		if _, err := pool.Exec(t.Context(),
			`INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			 VALUES ($1,$2,$3,$4)`,
			vulnID, "nvd", f.PrimaryID, []byte(`{}`)); err != nil {
			t.Fatalf("写入来源失败：%v", err)
		}
	}

	for _, s := range f.ExtraSources {
		if _, err := pool.Exec(t.Context(),
			`INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
			 VALUES ($1,$2,$3,$4)`,
			vulnID, s[0], s[1], []byte(`{}`)); err != nil {
			t.Fatalf("写入来源失败：%v", err)
		}
	}

	if len(f.RefURLs) > 0 {
		if _, err := pool.Exec(t.Context(),
			`UPDATE vulnerabilities SET ref_urls = $2 WHERE id = $1::uuid`,
			vulnID, f.RefURLs); err != nil {
			t.Fatalf("写入参考链接失败：%v", err)
		}
	}

	if _, err := pool.Exec(t.Context(),
		`INSERT INTO affected_products (vulnerability_id, source, vendor, product,
			range_kind, version_start, version_end, version_end_inclusive,
			version_exact, version_range_raw)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL,$9)`,
		vulnID, "nvd", f.Vendor, f.Product, f.RangeKind, f.VersionFrom,
		f.VersionTo, f.VersionEndInclusive, f.VersionRangeRaw); err != nil {
		t.Fatalf("写入受影响产品失败：%v", err)
	}
}

// seedSearchAlias 写入一条产品别名。
func seedSearchAlias(t *testing.T, pool *pgxpool.Pool, alias, vendor, product string) {
	t.Helper()
	if _, err := pool.Exec(t.Context(),
		`INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
		 VALUES ($1,$2,$3,$4,'seed')`, alias, vendor, product, alias); err != nil {
		t.Fatalf("写入别名失败：%v", err)
	}
}

// searchFloat 返回 float64 指针。
func searchFloat(v float64) *float64 { return &v }

// searchTime 返回 RFC3339 时间指针。
func searchTime(v string) *time.Time {
	tv, err := time.Parse(time.RFC3339, v)
	if err != nil {
		panic(err)
	}
	return &tv
}

// TestHandleSearch_RequiresLogin 断言未登录时返回 401。
func TestHandleSearch_RequiresLogin(t *testing.T) {
	e := newSearchEnv(t)

	rr := e.do(t, searchTestPath, `{"software_name":"nginx"}`, false)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应返回 401，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := searchErrorCode(t, rr); code != codeUnauthorized {
		t.Errorf("错误码 = %q，期望 %q", code, codeUnauthorized)
	}
}

// TestHandleSearch_EmptyRequest 断言既没有请求体也没有查询参数时返回 200：
// 空条件是合法请求，内容是最近更新的漏洞。
func TestHandleSearch_EmptyRequest(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "旧漏洞", Severity: "low",
		CVSS: searchFloat(3.0), Published: searchTime("2024-01-01T00:00:00Z"),
	})
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0002", Title: "新漏洞", Severity: "critical",
		CVSS: searchFloat(9.8), Published: searchTime("2024-05-01T00:00:00Z"),
	})

	rr := e.search(t, searchTestPath, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("空请求应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 2 {
		t.Fatalf("命中数 = %d，期望 2（空条件应返回最近更新的漏洞）", resp.Total)
	}
	if len(resp.Items) != 2 || resp.Items[0].PrimaryID != "CVE-2024-0002" {
		t.Errorf("结果 = %+v，期望第一条是 CVE-2024-0002", resp.Items)
	}
}

// TestHandleSearch_FilterByIDAndSource 断言按漏洞 ID 与数据来源过滤可用。
func TestHandleSearch_FilterByIDAndSource(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2025-47278", Title: "命中漏洞", Severity: "high",
		CVSS: searchFloat(7.5), Published: searchTime("2025-01-01T00:00:00Z"),
		WithSource: true,
	})
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0002", Title: "无关漏洞", Severity: "low",
		CVSS: searchFloat(3.0), Published: searchTime("2024-01-01T00:00:00Z"),
	})

	rr := e.search(t, searchTestPath, `{"id":"CVE-2025-47278"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("按 ID 检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 || resp.Items[0].PrimaryID != "CVE-2025-47278" {
		t.Errorf("按 ID 检索结果 = %+v，期望只命中 CVE-2025-47278", resp.Items)
	}

	// 来源过滤：只有写了来源记录的那条命中。
	rr = e.search(t, searchTestPath, `{"source":"nvd"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("按来源检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp = decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 || resp.Items[0].PrimaryID != "CVE-2025-47278" {
		t.Errorf("按来源检索结果 = %+v，期望只命中 CVE-2025-47278", resp.Items)
	}
}

// TestHandleSearch_InvalidJSONBody 断言请求体不是合法 JSON 时返回 400。
func TestHandleSearch_InvalidJSONBody(t *testing.T) {
	e := newSearchEnv(t)

	rr := e.search(t, searchTestPath, `{"software_name":`)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("非法 JSON 应返回 400，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if code := searchErrorCode(t, rr); code != codeInvalidRequest {
		t.Errorf("错误码 = %q，期望 %q", code, codeInvalidRequest)
	}
	if msg := searchErrorMessage(t, rr); msg != msgSearchBodyFormat {
		t.Errorf("错误文案 = %q，期望 %q", msg, msgSearchBodyFormat)
	}
}

// TestHandleSearch_HitBySoftwareName 断言合法请求命中并正确回显结果。
func TestHandleSearch_HitBySoftwareName(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞", Description: "远程代码执行",
		Severity: "high", CVSS: searchFloat(7.5), Published: searchTime("2024-01-01T00:00:00Z"),
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
		WithSource: true,
	})
	// 另一个产品的漏洞不应被命中。
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0002", Title: "apache 漏洞",
		Vendor: "apache", Product: "httpd",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath, `{"software_name":"nginx","version":"1.5"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}

	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 {
		t.Fatalf("total = %d，期望 1（响应体 %s）", resp.Total, rr.Body.String())
	}
	if len(resp.Items) != 1 {
		t.Fatalf("items 条数 = %d，期望 1", len(resp.Items))
	}

	item := resp.Items[0]
	if item.PrimaryID != "CVE-2024-0001" {
		t.Errorf("primary_id = %q，期望 CVE-2024-0001", item.PrimaryID)
	}
	if item.VersionMatch != "range" {
		t.Errorf("version_match = %q，期望 range", item.VersionMatch)
	}
	if item.Severity != "high" {
		t.Errorf("severity = %q，期望 high", item.Severity)
	}
	if item.Status != "active" {
		t.Errorf("status = %q，期望 active", item.Status)
	}
	if item.Title != "nginx 漏洞" || item.Description != "远程代码执行" {
		t.Errorf("标题/描述 = %q / %q，期望原样返回", item.Title, item.Description)
	}
	if item.CVSSV3Score == nil || *item.CVSSV3Score != 7.5 {
		t.Errorf("cvss_v3_score = %v，期望 7.5", item.CVSSV3Score)
	}
	if item.PublishedAt == nil || *item.PublishedAt != "2024-01-01T00:00:00Z" {
		t.Errorf("published_at = %v，期望 2024-01-01T00:00:00Z", item.PublishedAt)
	}
	if item.Software != "nginx" {
		t.Errorf("software = %q，期望 nginx（请求里的 software_name 原样回显）", item.Software)
	}
	if len(item.SourceIDs) != 1 || item.SourceIDs[0] != "CVE-2024-0001" {
		t.Errorf("source_ids = %v，期望 [CVE-2024-0001]", item.SourceIDs)
	}

	// 顶层字段来自检索结果。
	if resp.Page != 1 || resp.PageSize != 20 {
		t.Errorf("分页回显 = (%d,%d)，期望 (1,20)", resp.Page, resp.PageSize)
	}
	if resp.EnhancementStatus != "none" || resp.Degraded || resp.DegradedReason != "" {
		t.Errorf("增强状态 = (%q,%v,%q)，期望 (none,false,\"\")",
			resp.EnhancementStatus, resp.Degraded, resp.DegradedReason)
	}
}

// TestHandleSearch_AliasHit 断言通过别名命中受影响产品里的漏洞。
func TestHandleSearch_AliasHit(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞",
		Vendor: "f5", Product: "nginx",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	// 别名：nginx → (f5, nginx)。
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath, `{"software_name":"nginx"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("别名命中数 = %d（items %d），期望 1（响应体 %s）",
			resp.Total, len(resp.Items), rr.Body.String())
	}
	if resp.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("primary_id = %q，期望 CVE-2024-0001", resp.Items[0].PrimaryID)
	}
}

// TestHandleSearch_SourceIDsEmptyArray 断言没有来源记录时 source_ids 是 [] 而不是 null。
func TestHandleSearch_SourceIDsEmptyArray(t *testing.T) {
	e := newSearchEnv(t)

	// 不写来源记录：source_ids 应为空数组。
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "无来源漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath, `{"software_name":"nginx"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"source_ids":[]`) {
		t.Errorf("响应体应包含 \"source_ids\":[]，实际：%s", rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), `"source_ids":null`) {
		t.Errorf("响应体不应包含 \"source_ids\":null，实际：%s", rr.Body.String())
	}
}

// TestHandleSearch_SourcesAndRefURLs 断言检索结果带来源明细与参考链接：
// 前端靠它们把编号渲染成链接（从 CVE 钻到 AVD 详情、再从 AVD 钻回 CVE）。
func TestHandleSearch_SourcesAndRefURLs(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2026-145613", Title: "Windows 权限提升漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
		WithSource:   true,
		RefURLs:      []string{"https://avd.aliyun.com/detail?id=AVD-2026-1963026"},
		ExtraSources: [][2]string{{"avd", "AVD-2026-1963026"}},
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath, `{"software_name":"nginx"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if len(resp.Items) != 1 {
		t.Fatalf("items 条数 = %d，期望 1", len(resp.Items))
	}
	item := resp.Items[0]

	if len(item.Sources) != 2 {
		t.Fatalf("sources 条数 = %d，期望 2（nvd + avd）：%+v", len(item.Sources), item.Sources)
	}
	// 按来源名排序：avd 在前，nvd 在后。
	if item.Sources[0].Source != "avd" || item.Sources[0].SourceID != "AVD-2026-1963026" {
		t.Errorf("sources[0] = %+v，期望 avd/AVD-2026-1963026", item.Sources[0])
	}
	if item.Sources[1].Source != "nvd" || item.Sources[1].SourceID != "CVE-2026-145613" {
		t.Errorf("sources[1] = %+v，期望 nvd/CVE-2026-145613", item.Sources[1])
	}
	if len(item.RefURLs) != 1 || !strings.Contains(item.RefURLs[0], "AVD-2026-1963026") {
		t.Errorf("ref_urls = %v，期望含 AVD 详情页链接", item.RefURLs)
	}
}

// TestHandleSearch_VersionFilter 断言版本不匹配时结果被过滤。
func TestHandleSearch_VersionFilter(t *testing.T) {
	e := newSearchEnv(t)

	// 受影响版本区间 1.0 - 1.9。
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
		VersionRangeRaw: "unspecified",
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	// 版本 2.0 不在受影响区间 → 过滤掉。
	rr := e.search(t, searchTestPath, `{"software_name":"nginx","version":"2.0"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 0 || len(resp.Items) != 0 {
		t.Fatalf("版本不匹配应命中 0 条，实际 total=%d items=%d", resp.Total, len(resp.Items))
	}

	// 版本 1.5 在受影响区间 → 命中。
	rr = e.search(t, searchTestPath, `{"software_name":"nginx","version":"1.5"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp = decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("版本匹配应命中 1 条，实际 total=%d items=%d", resp.Total, len(resp.Items))
	}
	if resp.Items[0].VersionMatch != "range" {
		t.Errorf("version_match = %q，期望 range", resp.Items[0].VersionMatch)
	}
}

// TestHandleSearch_IncludeWithdrawn 断言默认排除 withdrawn、显式包含时如实返回状态。
func TestHandleSearch_IncludeWithdrawn(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "正常漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0003", Title: "已撤回漏洞", Status: "withdrawn",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	// 默认排除 withdrawn。
	rr := e.search(t, searchTestPath, `{"software_name":"nginx"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 {
		t.Fatalf("默认应命中 1 条，实际 %d（响应体 %s）", resp.Total, rr.Body.String())
	}
	for _, item := range resp.Items {
		if item.PrimaryID == "CVE-2024-0003" {
			t.Errorf("默认不应返回 withdrawn 记录，实际：%s", rr.Body.String())
		}
	}

	// include_withdrawn=true 时包含，且状态如实为 withdrawn。
	rr = e.search(t, searchTestPath, `{"software_name":"nginx","include_withdrawn":true}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp = decodeSearchResponse(t, rr)
	if resp.Total != 2 {
		t.Fatalf("include_withdrawn=true 应命中 2 条，实际 %d（响应体 %s）",
			resp.Total, rr.Body.String())
	}
	var found bool
	for _, item := range resp.Items {
		if item.PrimaryID == "CVE-2024-0003" {
			found = true
			if item.Status != "withdrawn" {
				t.Errorf("状态 = %q，期望 withdrawn", item.Status)
			}
		}
	}
	if !found {
		t.Errorf("include_withdrawn=true 应返回 CVE-2024-0003，实际：%s", rr.Body.String())
	}
}

// TestHandleSearch_QueryParamsOverrideBody 断言 URL 查询参数覆盖请求体同名字段。
func TestHandleSearch_QueryParamsOverrideBody(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞",
		Vendor: "f5", Product: "nginx",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0002", Title: "apache 漏洞",
		Vendor: "apache", Product: "httpd",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	// 请求体写 apache，URL 查询参数写 nginx：URL 优先，应命中 nginx 的漏洞。
	rr := e.search(t, searchTestPath+"?software_name=nginx", `{"software_name":"apache"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("命中数 = %d（items %d），期望 1（响应体 %s）",
			resp.Total, len(resp.Items), rr.Body.String())
	}
	if resp.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("primary_id = %q，期望 CVE-2024-0001（URL 查询参数应覆盖请求体）",
			resp.Items[0].PrimaryID)
	}
	if resp.Items[0].Software != "nginx" {
		t.Errorf("software = %q，期望 nginx", resp.Items[0].Software)
	}
}

// TestHandleSearch_BodyPaginationRespected 断言请求体里的分页参数生效。
func TestHandleSearch_BodyPaginationRespected(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞一",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0002", Title: "nginx 漏洞二",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath, `{"software_name":"nginx","page":2,"page_size":1}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 2 {
		t.Errorf("total = %d，期望 2", resp.Total)
	}
	if len(resp.Items) != 1 {
		t.Fatalf("第 2 页每页 1 条应有 1 条，实际 %d", len(resp.Items))
	}
	if resp.Page != 2 || resp.PageSize != 1 {
		t.Errorf("分页回显 = (%d,%d)，期望 (2,1)", resp.Page, resp.PageSize)
	}
}

// TestHandleSearch_QueryPaginationOverridesBody 断言 URL 查询参数覆盖请求体的分页。
func TestHandleSearch_QueryPaginationOverridesBody(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath+"?page=1&page_size=5", `{"software_name":"nginx","page":3,"page_size":50}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Page != 1 || resp.PageSize != 5 {
		t.Errorf("分页回显 = (%d,%d)，期望 (1,5)（URL 查询参数应覆盖请求体）",
			resp.Page, resp.PageSize)
	}
}

// TestHandleSearch_QueryParamsOnly 断言只用 URL 查询参数也能检索。
func TestHandleSearch_QueryParamsOnly(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-0001", Title: "nginx 漏洞",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEndInclusive: true,
	})
	seedSearchAlias(t, e.pool, "nginx", "f5", "nginx")

	rr := e.search(t, searchTestPath+"?software_name=nginx&version=1.5", "")
	if rr.Code != http.StatusOK {
		t.Fatalf("检索应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("命中数 = %d（items %d），期望 1（响应体 %s）",
			resp.Total, len(resp.Items), rr.Body.String())
	}
	if resp.Items[0].VersionMatch != "range" {
		t.Errorf("version_match = %q，期望 range", resp.Items[0].VersionMatch)
	}
}

// TestHandleSearch_EnableRerankDegrades 断言开启重排但未配置重排服务时，
// 检索仍然返回 200，并按 M3-01 的口径标记降级原因 rerank_not_configured。
func TestHandleSearch_EnableRerankDegrades(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-9101",
		Title:     "nginx 远程代码执行",
		CVSS:      searchFloat(9.1),
	})

	rr := e.search(t, searchTestPath, `{"software_name":"nginx","enable_rerank":true}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("开启重排应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if !resp.Degraded {
		t.Fatalf("未配置重排服务时应标记降级，实际响应 %s", rr.Body.String())
	}
	if resp.DegradedReason != "rerank_not_configured" {
		t.Fatalf("降级原因 = %q，期望 %q", resp.DegradedReason, "rerank_not_configured")
	}
	if len(resp.Items) == 0 {
		t.Fatal("降级时仍应返回纯工程结果")
	}
}

// TestHandleSearch_EnableRerankQueryParam 断言 URL 查询参数也能开启重排。
func TestHandleSearch_EnableRerankQueryParam(t *testing.T) {
	e := newSearchEnv(t)

	seedSearchFixture(t, e.pool, searchFixture{
		PrimaryID: "CVE-2024-9102",
		Title:     "nginx 拒绝服务",
		CVSS:      searchFloat(7.5),
	})

	req := httptest.NewRequest(http.MethodPost, searchTestPath+"?enable_rerank=1", bytes.NewReader([]byte(`{"software_name":"nginx"}`)))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: e.cookie})
	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("查询参数开启重排应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	resp := decodeSearchResponse(t, rr)
	if resp.DegradedReason != "rerank_not_configured" {
		t.Fatalf("降级原因 = %q，期望 %q", resp.DegradedReason, "rerank_not_configured")
	}
}
