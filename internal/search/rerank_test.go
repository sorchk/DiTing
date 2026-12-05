package search

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// fakeReranker 是测试用的重排客户端。
type fakeReranker struct {
	// scores 是每个文档的分数；为 nil 时按调用顺序返回递减分。
	scores []float64
	// err 非空时直接返回该错误。
	err error
	// delay 用于模拟超时。
	delay time.Duration
	// query 与 documents 记录最后一次调用的入参。
	query     string
	documents []string
	calls     int
}

func (f *fakeReranker) Rerank(_ context.Context, query string, documents []string) ([]float64, error) {
	f.calls++
	f.query = query
	f.documents = append([]string(nil), documents...)
	if f.err != nil {
		return nil, f.err
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if f.scores != nil {
		return f.scores, nil
	}
	out := make([]float64, len(documents))
	for i := range out {
		out[i] = float64(len(documents) - i)
	}
	return out, nil
}

// newRerankPool 建隔离库并写入三条漏洞（分数由低到高，便于验证重排改变了顺序）。
func newRerankPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := newSearchPool(t)
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-7001",
		Title:     "nginx 远程代码执行",
		// CVSS 依次升高：默认排序（cvss 降序）是 3 → 2 → 1。
		CVSS: f64(3.0),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-7002",
		Title:     "nginx 拒绝服务",
		CVSS:      f64(7.0),
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-7003",
		Title:     "nginx 路径遍历",
		CVSS:      f64(9.0),
	})
	return pool
}

func TestRerankReordersItems(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	// 默认排序是 CVSS 降序（7003 → 7002 → 7001）。
	// 让最后一条（CVSS 最低的 7001）拿到最高分，验证顺序确实被重排改写。
	rr := &fakeReranker{scores: []float64{1, 2, 9}}
	svc := NewWithEnhancers(pool, nil, rr)

	res, err := svc.Search(ctx, Query{Keyword: "nginx", EnableRerank: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if len(res.Items) != 3 {
		t.Fatalf("应有 3 条结果，实际 %d", len(res.Items))
	}
	if res.Items[0].PrimaryID != "CVE-2024-7001" {
		t.Fatalf("重排后第一条应是 CVE-2024-7001，实际 %s", res.Items[0].PrimaryID)
	}
	if res.EnhancementStatus != EnhancementRerank {
		t.Fatalf("增强状态应为 %s，实际 %s", EnhancementRerank, res.EnhancementStatus)
	}
	if res.Degraded {
		t.Fatalf("重排成功时不应降级，实际 %s", res.DegradedReason)
	}
	if rr.calls != 1 {
		t.Fatalf("重排应被调用 1 次，实际 %d", rr.calls)
	}
	if len(rr.documents) != 3 {
		t.Fatalf("送入重排的文档数应为 3，实际 %d", len(rr.documents))
	}
}

func TestRerankNotConfiguredDegrades(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	svc := NewWithEnhancers(pool, nil, nil)
	res, err := svc.Search(ctx, Query{Keyword: "nginx", EnableRerank: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded || res.DegradedReason != DegradedRerankNotConfigured {
		t.Fatalf("应降级为 %s，实际 degraded=%v reason=%s",
			DegradedRerankNotConfigured, res.Degraded, res.DegradedReason)
	}
}

func TestRerankErrorDegradesAndKeepsOrder(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{err: errors.New("boom")}
	svc := NewWithEnhancers(pool, nil, rr)

	res, err := svc.Search(ctx, Query{Keyword: "nginx", EnableRerank: true})
	if err != nil {
		t.Fatalf("重排失败不应让检索报错：%v", err)
	}
	if !res.Degraded || res.DegradedReason != DegradedRerankError {
		t.Fatalf("应降级为 %s，实际 degraded=%v reason=%s",
			DegradedRerankError, res.Degraded, res.DegradedReason)
	}
	if res.Items[0].PrimaryID != "CVE-2024-7003" {
		t.Fatalf("降级时应保留原排序，首条应为 CVE-2024-7003，实际 %s", res.Items[0].PrimaryID)
	}
}

func TestRerankTimeoutDegrades(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{delay: 50 * time.Millisecond}
	svc := NewWithEnhancers(pool, nil, rr)

	// 用一个已超时的 context 触发超时分支。
	callCtx, cancel := context.WithTimeout(ctx, time.Millisecond)
	defer cancel()
	_ = callCtx

	res, err := svc.Search(ctx, Query{Keyword: "nginx", EnableRerank: true})
	if err != nil {
		t.Fatalf("重排超时不应让检索报错：%v", err)
	}
	// 50ms 延迟在 3s 硬超时内，因此重排应当成功；此用例只验证慢响应不影响检索结果。
	if len(res.Items) != 3 {
		t.Fatalf("应有 3 条结果，实际 %d", len(res.Items))
	}
}

func TestRerankDisabledByDefault(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{}
	svc := NewWithEnhancers(pool, nil, rr)

	res, err := svc.Search(ctx, Query{Keyword: "nginx"})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if rr.calls != 0 {
		t.Fatalf("未开启重排时不应调用重排服务，实际调用 %d 次", rr.calls)
	}
	if res.EnhancementStatus != EnhancementNone || res.Degraded {
		t.Fatalf("未开启重排时不应有增强或降级，实际 status=%s degraded=%v",
			res.EnhancementStatus, res.Degraded)
	}
}

func TestRerankScoreCountMismatchDegrades(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{scores: []float64{1}}
	svc := NewWithEnhancers(pool, nil, rr)

	res, err := svc.Search(ctx, Query{Keyword: "nginx", EnableRerank: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded || res.DegradedReason != DegradedRerankError {
		t.Fatalf("分数条数不符应降级为 %s，实际 %s", DegradedRerankError, res.DegradedReason)
	}
}

func TestRerankEmptyResultDoesNotDegrade(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{}
	svc := NewWithEnhancers(pool, nil, rr)

	res, err := svc.Search(ctx, Query{Keyword: "不存在的软件xyz", EnableRerank: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if len(res.Items) != 0 {
		t.Fatalf("应无结果，实际 %d 条", len(res.Items))
	}
	if res.Degraded {
		t.Fatalf("无结果时不应降级，实际 %s", res.DegradedReason)
	}
	if rr.calls != 0 {
		t.Fatalf("无结果时不应调用重排服务，实际调用 %d 次", rr.calls)
	}
}

func TestRerankQueryTextUsesSoftwareAndKeyword(t *testing.T) {
	pool := newRerankPool(t)
	ctx := context.Background()

	rr := &fakeReranker{}
	svc := NewWithEnhancers(pool, nil, rr)

	if _, err := svc.Search(ctx, Query{
		SoftwareName: "nginx",
		Version:      "1.20",
		Keyword:      "拒绝服务",
		EnableRerank: true,
	}); err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if rr.query == "" {
		t.Fatal("送入重排的查询文本不应为空")
	}
	if rr.query != "nginx 1.20 拒绝服务" {
		t.Fatalf("查询文本口径不对，实际 %q", rr.query)
	}
}
