// 本文件是运维接口 GET /api/v1/etl/backfill 的测试（M2-02 / D19）。
package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// backfillTestPath 是回填进度接口的路径。
const backfillTestPath = "/api/v1/etl/backfill"

// newBackfillEnv 建立测试环境：迁移好的库 + 已登录 admin 会话 + 真实路由。
func newBackfillEnv(t *testing.T) *searchEnv {
	t.Helper()

	env := newSearchEnv(t)
	gin.SetMode(gin.TestMode)
	r := gin.New()
	// 与生产路由一致：需要登录 + 仅 admin。
	r.GET(backfillTestPath, env.server.requireAuth(), env.server.requireAdmin(), env.server.handleBackfillProgress)
	env.router = r
	return env
}

// seedBackfillJobs 造出「一条完成、一条待办」的任务状态。
func seedBackfillJobs(t *testing.T, env *searchEnv) {
	t.Helper()
	ctx := t.Context()

	var a, b string
	if err := env.pool.QueryRow(ctx, `
		INSERT INTO vulnerabilities (primary_id, title, status, embedded_at)
		VALUES ('CVE-2024-7001','已嵌入漏洞','active',NOW()) RETURNING id::text`).Scan(&a); err != nil {
		t.Fatalf("插入漏洞失败：%v", err)
	}
	if err := env.pool.QueryRow(ctx, `
		INSERT INTO vulnerabilities (primary_id, title, status)
		VALUES ('CVE-2024-7002','待回填漏洞','active') RETURNING id::text`).Scan(&b); err != nil {
		t.Fatalf("插入漏洞失败：%v", err)
	}
	if _, err := env.pool.Exec(ctx, `
		INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		VALUES ($1::uuid,'done',NOW()), ($2::uuid,'pending',NOW())`, a, b); err != nil {
		t.Fatalf("写入任务失败：%v", err)
	}
}

func TestBackfillProgressReturnsCounts(t *testing.T) {
	env := newBackfillEnv(t)
	seedBackfillJobs(t, env)

	req := httptest.NewRequest(http.MethodGet, backfillTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}

	var resp backfillResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v（响应体：%s）", err, rr.Body.String())
	}
	if resp.Total != 2 || resp.Done != 1 || resp.Pending != 1 || resp.Embedded != 1 {
		t.Errorf("进度统计不符：%+v", resp)
	}
	if resp.Ready {
		t.Error("还有待办任务时 ready 应为 false")
	}
}

func TestBackfillProgressReadyWhenQueueEmpty(t *testing.T) {
	env := newBackfillEnv(t)

	req := httptest.NewRequest(http.MethodGet, backfillTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d", rr.Code)
	}
	var resp backfillResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if !resp.Ready {
		t.Errorf("队列为空时 ready 应为 true，实际 %+v", resp)
	}
}

func TestBackfillProgressRequiresSession(t *testing.T) {
	env := newBackfillEnv(t)

	req := httptest.NewRequest(http.MethodGet, backfillTestPath, nil)
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未带会话应返回 401，实际 %d", rr.Code)
	}
}

// 保证测试用到的依赖可用（沿用 handlers_search_test.go 的夹具，这里显式引用避免被误删）。
var (
	_ = auth.NewSessionManager
	_ = config.Config{}
	_ = store.Migrate
	_ = testsupport.NewTestDB
	_ = time.Hour
)
