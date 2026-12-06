package vector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/embedding"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newPool 建隔离测试库并跑迁移（含 0007 的向量列与 embedding_meta）。
func newPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	testsupport.RequireVector(t)
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// insertVuln 插入一条漏洞并返回其 id。
func insertVuln(t *testing.T, pool *pgxpool.Pool, primaryID, title string) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(),
		`INSERT INTO vulnerabilities (primary_id, title, description, severity, status)
		 VALUES ($1,$2,$3,'medium','active') RETURNING id::text`,
		primaryID, title, title+" 描述").Scan(&id)
	if err != nil {
		t.Fatalf("插入漏洞失败：%v", err)
	}
	return id
}

// enqueue 写入一条待办任务（与 ETL 入队口径一致）。
func enqueue(t *testing.T, pool *pgxpool.Pool, vulnID string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		 VALUES ($1,'pending',NOW())
		 ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`,
		vulnID); err != nil {
		t.Fatalf("写入向量任务失败：%v", err)
	}
}

// fakeEmbedServer 返回一个总是成功的 OpenAI 兼容向量服务。
func fakeEmbedServer(t *testing.T, dim int, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		var req struct {
			Input []string `json:"input"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		vec := make([]float32, dim)
		for i := range vec {
			vec[i] = 0.1
		}
		type item struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}
		resp := struct {
			Data []item `json:"data"`
		}{}
		for i := range req.Input {
			resp.Data = append(resp.Data, item{Index: i, Embedding: vec})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestWorkerMarksJobDoneAndWritesVector(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0001", "nginx 越界读")
	enqueue(t, pool, vulnID)

	srv := fakeEmbedServer(t, 1024, nil)
	client, err := embedding.New(embedding.Config{
		BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}

	w := NewWorker(pool, client, Options{})
	stats, err := w.RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce 返回错误：%v", err)
	}
	if stats.Done != 1 {
		t.Fatalf("应完成 1 条任务，实际 %d（失败 %d）", stats.Done, stats.Failed)
	}

	var status string
	var model string
	var embedded bool
	if err := pool.QueryRow(ctx, `
		SELECT j.status, coalesce(v.embedding_model,''), v.embedded_at IS NOT NULL
		  FROM embedding_jobs j JOIN vulnerabilities v ON v.id = j.vulnerability_id
		 WHERE j.vulnerability_id = $1::uuid`, vulnID).Scan(&status, &model, &embedded); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "done" {
		t.Errorf("任务状态应为 done，实际 %s", status)
	}
	if model != "bge-m3" {
		t.Errorf("embedding_model 应为 bge-m3，实际 %q", model)
	}
	if !embedded {
		t.Error("embedded_at 应已写入")
	}

	var dims int
	if err := pool.QueryRow(ctx, `SELECT vector_dims(embedding) FROM vulnerabilities WHERE id=$1::uuid`,
		vulnID).Scan(&dims); err != nil {
		t.Fatalf("读取向量维度失败：%v", err)
	}
	if dims != 1024 {
		t.Errorf("向量维度应为 1024，实际 %d", dims)
	}
}

func TestWorkerRetriesThenMarksFailed(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0002", "redis 越界写")
	enqueue(t, pool, vulnID)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"message":"boom"}}`))
	}))
	defer srv.Close()

	client, err := embedding.New(embedding.Config{
		BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}

	// 退避设为 0：本用例只关心「重试到上限即判死」，退避行为另有专门用例。
	opts := Options{MaxAttempts: 3, RetryBackoff: 0}
	// 失败一次记一次重试：连跑 3 轮才到上限。
	for i := 0; i < 3; i++ {
		if _, err := NewWorker(pool, client, opts).RunOnce(ctx); err != nil {
			t.Fatalf("第 %d 轮 RunOnce 返回错误：%v", i+1, err)
		}
	}

	var status string
	var attempts int
	var lastErr string
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts, coalesce(last_error,'') FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "failed" {
		t.Errorf("重试 3 次后应标记 failed，实际 %s（attempts=%d）", status, attempts)
	}
	if attempts < 3 {
		t.Errorf("attempts 应 >= 3，实际 %d", attempts)
	}
	if !strings.Contains(lastErr, "boom") {
		t.Errorf("last_error 应带服务端原因，实际 %q", lastErr)
	}
	if got := hits.Load(); got != 3 {
		t.Errorf("应恰好请求 3 次（不含重试退避），实际 %d", got)
	}
}

func TestWorkerSkipsDoneAndEmptyQueue(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0003", "openssl 内存泄漏")
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts) VALUES ($1,'done',1)`,
		vulnID); err != nil {
		t.Fatalf("写入已完成任务失败：%v", err)
	}

	srv := fakeEmbedServer(t, 1024, nil)
	client, _ := embedding.New(embedding.Config{BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: time.Second})

	stats, err := NewWorker(pool, client, Options{}).RunOnce(ctx)
	if err != nil {
		t.Fatalf("RunOnce 返回错误：%v", err)
	}
	if stats.Done != 0 || stats.Failed != 0 {
		t.Errorf("已完成的任务不应再被处理，实际 done=%d failed=%d", stats.Done, stats.Failed)
	}
}

func TestWorkerRequeuesOnAttemptLimit(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0004", "kafka 反序列化")
	// attempts 已达上限：本轮不应再请求向量服务。
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts, last_error)
		 VALUES ($1,'pending',3,'synthetic')`, vulnID); err != nil {
		t.Fatalf("写入超限任务失败：%v", err)
	}

	var hits atomic.Int64
	srv := fakeEmbedServer(t, 1024, &hits)
	client, _ := embedding.New(embedding.Config{BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: time.Second})

	if _, err := NewWorker(pool, client, Options{MaxAttempts: 3}).RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce 返回错误：%v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("attempts 已达上限时不应再请求向量服务，实际请求 %d 次", hits.Load())
	}

	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "failed" {
		t.Errorf("超限任务应被标记 failed，实际 %s", status)
	}
}

// TestWorkerBackoffHidesJobUntilDue 失败的任务在退避到期前不该被再次捞出来。
//
// 这是迁移 0008 的核心行为：上游短暂返回 503 时，若失败任务立刻可见，
// 三次重试会在几秒内耗尽，整批记录被判死。
func TestWorkerBackoffHidesJobUntilDue(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0005", "log4j 远程代码执行")
	enqueue(t, pool, vulnID)

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream connection failed"}}`))
	}))
	defer srv.Close()

	client, err := embedding.New(embedding.Config{
		BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}

	opts := Options{MaxAttempts: 3, RetryBackoff: 30 * time.Second}
	if _, err := NewWorker(pool, client, opts).RunOnce(ctx); err != nil {
		t.Fatalf("RunOnce 返回错误：%v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("首轮应只请求 1 次，实际 %d", hits.Load())
	}

	// 退避未到期：任务不可见，这一轮不会再请求向量服务。
	stats, err := NewWorker(pool, client, opts).RunOnce(ctx)
	if err != nil {
		t.Fatalf("第二轮 RunOnce 返回错误：%v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("退避期内不应再次请求向量服务，实际请求 %d 次", hits.Load())
	}
	if stats.Retried != 0 || stats.Done != 0 {
		t.Errorf("退避期内本轮不应有进展，实际 done=%d retried=%d", stats.Done, stats.Retried)
	}

	var status string
	var attempts int
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status, &attempts); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "pending" {
		t.Errorf("退避中的任务应保持 pending，实际 %s", status)
	}
	if attempts != 1 {
		t.Errorf("attempts 应为 1，实际 %d", attempts)
	}
}

// TestRequeueFailedResetsAttempts 失败的任务重排后应当回到 pending 且 attempts 清零。
func TestRequeueFailedResetsAttempts(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0006", "fastjson 反序列化")
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts, last_error)
		 VALUES ($1,'failed',3,'boom')`, vulnID); err != nil {
		t.Fatalf("写入失败任务失败：%v", err)
	}

	n, err := RequeueFailed(ctx, pool)
	if err != nil {
		t.Fatalf("重排失败任务出错：%v", err)
	}
	if n != 1 {
		t.Fatalf("应重排 1 条，实际 %d", n)
	}

	var status string
	var attempts int
	var lastErr *string
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts, last_error FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status, &attempts, &lastErr); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "pending" {
		t.Errorf("重排后应回到 pending，实际 %s", status)
	}
	if attempts != 0 {
		t.Errorf("重排后 attempts 应清零，实际 %d", attempts)
	}
	if lastErr != nil {
		t.Errorf("重排后应清空 last_error，实际 %q", *lastErr)
	}
}

// TestEnqueueAllMissingResetsFailedTasks 全量入队时，失败任务应当重新排队且 attempts 清零。
func TestEnqueueAllMissingResetsFailedTasks(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	vulnID := insertVuln(t, pool, "CVE-2024-0007", "spring4shell")
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts, last_error)
		 VALUES ($1,'failed',3,'boom')`, vulnID); err != nil {
		t.Fatalf("写入失败任务失败：%v", err)
	}

	if _, err := EnqueueAllMissing(ctx, pool); err != nil {
		t.Fatalf("全量入队出错：%v", err)
	}

	var status string
	var attempts int
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status, &attempts); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "pending" {
		t.Errorf("失败任务应被重新排队，实际 %s", status)
	}
	if attempts != 0 {
		t.Errorf("attempts 应清零（否则会被立刻判死），实际 %d", attempts)
	}
}

func TestProgressCounts(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	a := insertVuln(t, pool, "CVE-2024-0011", "a")
	b := insertVuln(t, pool, "CVE-2024-0012", "b")
	c := insertVuln(t, pool, "CVE-2024-0013", "c")
	enqueue(t, pool, a)
	enqueue(t, pool, b)
	enqueue(t, pool, c)
	if _, err := pool.Exec(ctx, `UPDATE embedding_jobs SET status='done' WHERE vulnerability_id=$1::uuid`, a); err != nil {
		t.Fatalf("更新状态失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE embedding_jobs SET status='failed' WHERE vulnerability_id=$1::uuid`, b); err != nil {
		t.Fatalf("更新状态失败：%v", err)
	}

	p, err := Progress(ctx, pool)
	if err != nil {
		t.Fatalf("Progress 返回错误：%v", err)
	}
	if p.Total != 3 || p.Done != 1 || p.Failed != 1 || p.Pending != 1 {
		t.Fatalf("进度统计不符：%+v", p)
	}
	if p.Embedded != 0 {
		t.Errorf("embedded 应为 0（未写向量），实际 %d", p.Embedded)
	}
}

func TestNewWorkerRequiresClient(t *testing.T) {
	pool := newPool(t)
	w := NewWorker(pool, nil, Options{})
	if _, err := w.RunOnce(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("未配置客户端时应返回 ErrNotConfigured，实际 %v", err)
	}
}

// basisVectorLiteral 构造 n 维、第 0 维为 1 的 pgvector 文本字面量。
func basisVectorLiteral(n int) string {
	parts := make([]string, n)
	for i := range parts {
		if i == 0 {
			parts[i] = "1"
			continue
		}
		parts[i] = "0"
	}
	return "[" + strings.Join(parts, ",") + "]"
}
