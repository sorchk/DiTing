package vector

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/embedding"
)

func TestConsumerConsumesPendingJobs(t *testing.T) {
	pool := newPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	vulnID := insertVuln(t, pool, "CVE-2024-0101", "consumer 消费待办")
	enqueue(t, pool, vulnID)

	srv := fakeEmbedServer(t, 1024, nil)
	client, err := embedding.New(embedding.Config{
		BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}

	c := NewConsumer(pool, client, ConsumerOptions{
		Workers: 1, BatchSize: 10, IdleInterval: 100 * time.Millisecond,
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.Run(ctx)
	}()

	if !waitJobStatus(t, pool, vulnID, "done", 15*time.Second) {
		var status string
		_ = pool.QueryRow(ctx, `SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
			vulnID).Scan(&status)
		t.Fatalf("消费者应在超时前完成待办，实际状态 %s", status)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("取消后消费者应在超时前退出")
	}
}

// TestConsumerLeavesFailedJobsAlone 已判失败的行不自动重排，
// 仍需 `diting embedding backfill --retry-failed` 手工捞回。
func TestConsumerLeavesFailedJobsAlone(t *testing.T) {
	pool := newPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	vulnID := insertVuln(t, pool, "CVE-2024-0102", "失败任务不被自动重试")
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts, last_error)
		 VALUES ($1,'failed',3,'boom')`, vulnID); err != nil {
		t.Fatalf("写入失败任务失败：%v", err)
	}

	srv := fakeEmbedServer(t, 1024, nil)
	client, _ := embedding.New(embedding.Config{
		BaseURL: srv.URL, Model: "bge-m3", Dim: 1024, Timeout: time.Second,
	})

	c := NewConsumer(pool, client, ConsumerOptions{
		Workers: 1, BatchSize: 10, IdleInterval: 100 * time.Millisecond,
	})
	runCtx, stop := context.WithCancel(ctx)
	go c.Run(runCtx)
	// 跑两轮足够：队列里没有可消费的待办，消费者应当空转而不是重排失败任务。
	time.Sleep(600 * time.Millisecond)
	stop()

	var status string
	var attempts int
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts FROM embedding_jobs WHERE vulnerability_id=$1::uuid`,
		vulnID).Scan(&status, &attempts); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "failed" {
		t.Errorf("已判失败的任务不应被自动重排，实际 %s", status)
	}
	if attempts != 3 {
		t.Errorf("attempts 不应被清零，实际 %d", attempts)
	}
}

// TestRequeueStaleOnlyTouchesStuckRows 重排只动「卡住」的行：
// 僵尸 processing 回 pending，仍在处理中的 processing 与已判 failed 的行保持原样。
func TestRequeueStaleOnlyTouchesStuckRows(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	stuck := insertVuln(t, pool, "CVE-2024-0103", "僵尸任务")
	fresh := insertVuln(t, pool, "CVE-2024-0104", "正在处理的任务")
	failed := insertVuln(t, pool, "CVE-2024-0105", "失败任务")

	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		 VALUES ($1,'processing', NOW() - INTERVAL '1 hour')`, stuck); err != nil {
		t.Fatalf("写入僵尸任务失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		 VALUES ($1,'processing', NOW())`, fresh); err != nil {
		t.Fatalf("写入处理中任务失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO embedding_jobs (vulnerability_id, status, attempts, last_error)
		 VALUES ($1,'failed',3,'boom')`, failed); err != nil {
		t.Fatalf("写入失败任务失败：%v", err)
	}

	n, err := RequeueStale(ctx, pool)
	if err != nil {
		t.Fatalf("重排僵尸任务出错：%v", err)
	}
	if n != 1 {
		t.Fatalf("应只重排 1 条僵尸任务，实际 %d", n)
	}

	var stuckStatus, freshStatus, failedStatus string
	if err := pool.QueryRow(ctx,
		`SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`, stuck).Scan(&stuckStatus); err != nil {
		t.Fatalf("查询僵尸任务状态失败：%v", err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`, fresh).Scan(&freshStatus); err != nil {
		t.Fatalf("查询处理中任务状态失败：%v", err)
	}
	if err := pool.QueryRow(ctx,
		`SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`, failed).Scan(&failedStatus); err != nil {
		t.Fatalf("查询失败任务状态失败：%v", err)
	}

	if stuckStatus != "pending" {
		t.Errorf("僵尸任务应回到 pending，实际 %s", stuckStatus)
	}
	if freshStatus != "processing" {
		t.Errorf("刚被处理的任务不应被重排，实际 %s", freshStatus)
	}
	if failedStatus != "failed" {
		t.Errorf("已判失败的任务不应被重排，实际 %s", failedStatus)
	}
}

// waitJobStatus 轮询等待任务进入期望状态。
func waitJobStatus(t *testing.T, pool *pgxpool.Pool, vulnID, want string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var status string
		err := pool.QueryRow(context.Background(),
			`SELECT status FROM embedding_jobs WHERE vulnerability_id=$1::uuid`, vulnID).Scan(&status)
		if err == nil && status == want {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return false
}
