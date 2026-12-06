// 本文件是运维接口（M3-04）的测试：
//
//	GET  /api/v1/etl/sources
//	POST /api/v1/etl/sources/:name/sync
//	GET  /api/v1/audit-logs
//	GET  /healthz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/store"
)

// 运维接口在测试里的路径。
const (
	etlSourcesTestPath = "/api/v1/etl/sources"
	etlSyncTestPath    = "/api/v1/etl/sources/:name/sync"
	etlRecordsTestPath = "/api/v1/etl/sources/:name/records"
	auditLogsTestPath  = "/api/v1/audit-logs"
	healthzTestPath    = "/healthz"
)

// newOpsEnv 建立运维接口的测试环境：已迁移的库 + admin 会话 + 真实路由。
//
// 与生产路由保持一致：需要登录、仅 admin 可访问。
func newOpsEnv(t *testing.T) *searchEnv {
	t.Helper()

	env := newSearchEnv(t)
	env.server.deps.Cfg.ETLSources = []string{"nvd", "osv"}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.GET(etlSourcesTestPath, env.server.requireAuth(), env.server.requireAdmin(), env.server.handleListETLSources)
	r.GET(etlRecordsTestPath, env.server.requireAuth(), env.server.requireAdmin(), env.server.handleListETLSourceRecords)
	r.POST(etlSyncTestPath, env.server.requireAuth(), env.server.requireAdmin(), env.server.handleTriggerETLSync)
	r.GET(auditLogsTestPath, env.server.requireAuth(), env.server.requireAdmin(), env.server.handleListAuditLogs)
	r.GET(healthzTestPath, env.server.handleHealthz)
	env.router = r
	return env
}

// TestListETLSourcesReturnsEnabled 断言来源列表返回配置里启用的来源。
func TestListETLSourcesReturnsEnabled(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, etlSourcesTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp etlSourcesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	// 启用的两个来源 + 固定补出的一行 CNNVD（导入通道）。
	if len(resp.Items) != 3 {
		t.Fatalf("应返回 3 个来源，实际 %d（%+v）", len(resp.Items), resp.Items)
	}
	if resp.Items[0].Source != "nvd" || resp.Items[1].Source != "osv" {
		t.Errorf("来源列表不符：%+v", resp.Items)
	}
	if !resp.Items[0].Enabled {
		t.Error("已启用的来源 Enabled 应为 true")
	}
}

// TestListETLSourcesRequiresSession 断言未登录时返回 401。
func TestListETLSourcesRequiresSession(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, etlSourcesTestPath, nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未带会话应返回 401，实际 %d", rr.Code)
	}
}

// TestTriggerETLSyncAccepted 断言手动触发返回 202 并调用触发器。
func TestTriggerETLSyncAccepted(t *testing.T) {
	env := newOpsEnv(t)

	var gotSource string
	var gotActor string
	env.server.deps.SyncTrigger = func(source string, actor string) error {
		gotSource = source
		gotActor = actor
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/nvd/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("状态码应为 202，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp syncAcceptedResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Source != "nvd" || resp.Status != "accepted" {
		t.Errorf("响应内容不符：%+v", resp)
	}
	if gotSource != "nvd" {
		t.Errorf("触发器收到的来源 = %q，期望 nvd", gotSource)
	}
	if gotActor == "" {
		t.Error("触发器应收到触发者用户名")
	}
}

// TestTriggerETLSyncRejectsUnknownSource 断言触发未启用的来源返回 400。
func TestTriggerETLSyncRejectsUnknownSource(t *testing.T) {
	env := newOpsEnv(t)

	env.server.deps.SyncTrigger = func(source string, actor string) error {
		t.Error("未启用的来源不应触发同步")
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/unknown-source/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("未启用的来源应返回 400，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
}

// TestTriggerETLSyncConflictWhenRunning 断言来源真的在同步时返回 409。
//
// 「真的在同步」的判据是 advisory lock：另一个实例（或本实例的调度器）
// 正在同步这个源时它持着锁，这时重复触发必须被挡住。
func TestTriggerETLSyncConflictWhenRunning(t *testing.T) {
	env := newOpsEnv(t)
	ctx := t.Context()

	if _, err := env.pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status) VALUES ('nvd', NOW(), 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	// 模拟另一个实例正在同步 nvd：持有该来源的 advisory lock。
	holder, err := env.pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("获取持锁连接失败：%v", err)
	}
	defer holder.Release()
	var got bool
	if err := holder.QueryRow(ctx,
		`SELECT pg_try_advisory_lock(hashtext($1)::bigint)`, "diting:etl:nvd").Scan(&got); err != nil {
		t.Fatalf("持有同步锁失败：%v", err)
	}
	if !got {
		t.Fatal("测试自身未能取得同步锁")
	}

	env.server.deps.SyncTrigger = func(source string, actor string) error {
		t.Error("正在同步的来源不应重复触发")
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/nvd/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusConflict {
		t.Fatalf("正在同步时应返回 409，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
}

// TestTriggerETLSyncAllowedWhenStaleRun 断言残留的 running 记录不再挡住手动触发。
//
// 进程被杀后 sync_runs 里会留下永远收不了尾的 running 行。没有实例持有同步锁
// 时它只是残留状态，不该让运维界面一直显示「同步中」并拒绝触发。
func TestTriggerETLSyncAllowedWhenStaleRun(t *testing.T) {
	env := newOpsEnv(t)
	ctx := t.Context()

	if _, err := env.pool.Exec(ctx, `
		INSERT INTO sync_runs (source, started_at, status) VALUES ('nvd', NOW(), 'running')`); err != nil {
		t.Fatalf("写入 sync_runs 失败：%v", err)
	}

	var triggered bool
	env.server.deps.SyncTrigger = func(source string, actor string) error {
		triggered = true
		return nil
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/nvd/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusAccepted {
		t.Fatalf("残留记录不应挡住触发，应返回 202，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	if !triggered {
		t.Error("应调用触发器")
	}
}

// TestTriggerETLSyncWithoutTrigger 断言未部署触发器时返回 503。
func TestTriggerETLSyncWithoutTrigger(t *testing.T) {
	env := newOpsEnv(t)
	env.server.deps.SyncTrigger = nil

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/nvd/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("未部署触发器时应返回 503，实际 %d", rr.Code)
	}
}

// TestListAuditLogsReturnsEntries 断言审计日志接口返回记录与总数。
func TestListAuditLogsReturnsEntries(t *testing.T) {
	env := newOpsEnv(t)
	ctx := t.Context()

	recorder := audit.New(env.pool)
	if err := recorder.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"method": "password"},
		IP:     "127.0.0.1",
	}); err != nil {
		t.Fatalf("写入审计记录失败：%v", err)
	}
	if err := recorder.Write(ctx, audit.Event{
		Action: audit.ActionMCPToolCall,
		Detail: map[string]any{"tool": "search_vulnerabilities"},
	}); err != nil {
		t.Fatalf("写入审计记录失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodGet, auditLogsTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp auditLogsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Total != 2 || len(resp.Items) != 2 {
		t.Fatalf("应返回 2 条记录，实际 total=%d items=%d", resp.Total, len(resp.Items))
	}
	// 按时间倒序，最新的一条在前。
	if resp.Items[0].Action != audit.ActionMCPToolCall {
		t.Errorf("应按时间倒序，第一条 = %q", resp.Items[0].Action)
	}
	// 主键必须真的带出来：之前视图漏了 ID，前端编号列全是 0。
	for _, item := range resp.Items {
		if item.ID <= 0 {
			t.Errorf("审计记录 ID 应大于 0，实际 %d（记录：%+v）", item.ID, item)
		}
	}
}

// TestListAuditLogsFilterByAction 断言按动作过滤生效。
func TestListAuditLogsFilterByAction(t *testing.T) {
	env := newOpsEnv(t)
	ctx := t.Context()

	recorder := audit.New(env.pool)
	if err := recorder.Write(ctx, audit.Event{Action: audit.ActionLogin}); err != nil {
		t.Fatalf("写入审计记录失败：%v", err)
	}
	if err := recorder.Write(ctx, audit.Event{Action: audit.ActionMCPToolCall}); err != nil {
		t.Fatalf("写入审计记录失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodGet, auditLogsTestPath+"?action="+audit.ActionMCPToolCall, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d", rr.Code)
	}
	var resp auditLogsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("按动作过滤后应只剩 1 条，实际 total=%d items=%d", resp.Total, len(resp.Items))
	}
	if resp.Items[0].Action != audit.ActionMCPToolCall {
		t.Errorf("返回的动作不符：%q", resp.Items[0].Action)
	}
}

// TestListAuditLogsInvalidParams 断言非法参数返回 400。
func TestListAuditLogsInvalidParams(t *testing.T) {
	env := newOpsEnv(t)

	cases := []string{
		auditLogsTestPath + "?mcp_token_id=not-a-uuid",
		auditLogsTestPath + "?from=yesterday",
		auditLogsTestPath + "?page=abc",
	}
	for _, path := range cases {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
		rr := httptest.NewRecorder()
		env.router.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Errorf("路径 %s 应返回 400，实际 %d", path, rr.Code)
		}
	}
}

// TestListAuditLogsFilterByUsername 断言按用户名过滤审计日志。
//
// 单用户模式下审计记录用 username 标识操作者，不再有用户 ID。
func TestListAuditLogsFilterByUsername(t *testing.T) {
	env := newOpsEnv(t)

	if env.server.deps.Audit == nil {
		env.server.deps.Audit = audit.New(env.pool)
	}
	if err := env.server.deps.Audit.Write(t.Context(), audit.Event{
		Username: "DiTing",
		Action:   audit.ActionMCPToolCall,
		Detail:   map[string]any{"tool": "search"},
	}); err != nil {
		t.Fatalf("写入审计事件失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodGet, auditLogsTestPath+"?username=DiTing", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp auditLogsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Username != "DiTing" {
		t.Errorf("按用户名过滤的结果不符：%+v", resp.Items)
	}
}

// TestListAuditLogsRequiresSession 断言未登录时返回 401。
func TestListAuditLogsRequiresSession(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, auditLogsTestPath, nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未带会话应返回 401，实际 %d", rr.Code)
	}
}

// TestHealthzOK 断言健康检查返回 200 且不需要鉴权。
//
// 探针拿不到会话 Cookie，带鉴权就没法当探针用。
func TestHealthzOK(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, healthzTestPath, nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp healthzResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Status != "ok" || resp.Database != "ok" {
		t.Errorf("健康状态不符：%+v", resp)
	}
	if resp.CheckedAt == "" {
		t.Error("checked_at 不应为空")
	}
}

// TestHealthzUnavailable 断言连接池不可用时返回 503。
func TestHealthzUnavailable(t *testing.T) {
	env := newOpsEnv(t)
	env.server.deps.Pool = nil

	req := httptest.NewRequest(http.MethodGet, healthzTestPath, nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("数据库不可用时应返回 503，实际 %d", rr.Code)
	}
	var resp healthzResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Status != "degraded" || resp.Database != "unavailable" {
		t.Errorf("健康状态不符：%+v", resp)
	}
}

// TestListETLSourceRecordsReturnsRows 断言明细接口返回分页数据与总数。
func TestListETLSourceRecordsReturnsRows(t *testing.T) {
	env := newOpsEnv(t)
	ctx := context.Background()

	if _, err := env.pool.Exec(ctx, `
		INSERT INTO vulnerabilities (primary_id, title, severity, published_at)
		VALUES ('CVE-2024-0001', 'Struts 反序列化漏洞', 'high', NOW())`); err != nil {
		t.Fatalf("写入漏洞失败：%v", err)
	}
	if _, err := env.pool.Exec(ctx, `
		INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
		SELECT id, 'osv', 'GHSA-aaaa', '{}'::jsonb FROM vulnerabilities WHERE primary_id = 'CVE-2024-0001'`); err != nil {
		t.Fatalf("写入来源关联失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/etl/sources/osv/records?page=1&page_size=20", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp etlSourceRecordsResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if resp.Total != 1 || len(resp.Items) != 1 {
		t.Fatalf("应返回 1 条明细，实际 total=%d items=%d", resp.Total, len(resp.Items))
	}
	if resp.Page != 1 || resp.PageSize != 20 {
		t.Errorf("分页参数不符：page=%d page_size=%d", resp.Page, resp.PageSize)
	}
	if resp.Items[0].PrimaryID != "CVE-2024-0001" || resp.Items[0].SourceID != "GHSA-aaaa" {
		t.Errorf("明细内容不符：%+v", resp.Items[0])
	}
}

// TestListETLSourceRecordsRejectsUnknownSource 断言未启用的来源被拒绝。
func TestListETLSourceRecordsRejectsUnknownSource(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/etl/sources/unknown-source/records", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("未启用的来源应返回 400，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
}

// TestListETLSourceRecordsRequiresSession 断言未登录时返回 401。
func TestListETLSourceRecordsRequiresSession(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/etl/sources/osv/records", nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未带会话应返回 401，实际 %d", rr.Code)
	}
}

// 保证测试用到的依赖可用（沿用其它测试文件的夹具，这里显式引用避免被误删）。
var (
	_ = config.Config{}
	_ = store.Migrate
	_ = time.Second
)

// TestListETLSourcesIncludesEnabledAVD 断言 AVD 开关打开后会出现在来源列表里。
//
// AVD 默认关闭（M3-02），但开关在系统设置里，打开后运维界面要能看到并触发它。
func TestListETLSourcesIncludesEnabledAVD(t *testing.T) {
	env := newOpsEnv(t)
	env.server.deps.Settings = settings.New(env.pool, []byte("0123456789abcdef0123456789abcdef"))

	if err := env.server.deps.Settings.Set(context.Background(), settings.KeyETLAVDEnabled, "true", false); err != nil {
		t.Fatalf("写入 AVD 开关失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodGet, etlSourcesTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp etlSourcesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	var found bool
	for _, item := range resp.Items {
		if item.Source == "avd" {
			found = true
			if !item.Enabled {
				t.Error("已开启的 AVD 应标记为 Enabled")
			}
		}
	}
	if !found {
		t.Fatalf("来源列表里应有 avd：%+v", resp.Items)
	}
}
