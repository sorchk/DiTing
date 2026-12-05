package etl_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
)

// TestLastSourceStartMissing 验证没同步过的来源返回 ErrNoSyncState。
func TestLastSourceStartMissing(t *testing.T) {
	pool := newSchedulerDB(t)
	_, err := etl.LastSourceStart(context.Background(), pool, "avd")
	if !errors.Is(err, etl.ErrNoSyncState) {
		t.Fatalf("期望 ErrNoSyncState，实际 %v", err)
	}
}

// TestLastSourceStartReturnsValue 验证能读到最近一次同步开始时间。
func TestLastSourceStartReturnsValue(t *testing.T) {
	pool := newSchedulerDB(t)
	ctx := context.Background()

	before := time.Now().Add(-time.Minute)
	if _, err := pool.Exec(ctx,
		`INSERT INTO sync_state (source, last_started_at, last_status) VALUES ($1, $2, 'running')`,
		"avd", before); err != nil {
		t.Fatalf("写入 sync_state 失败：%v", err)
	}

	got, err := etl.LastSourceStart(ctx, pool, "avd")
	if err != nil {
		t.Fatalf("读取失败：%v", err)
	}
	if got.Before(before.Add(-time.Second)) {
		t.Fatalf("读取到的时间不对：%s", got)
	}
}

// TestManualTriggerMarker 验证手动触发标记能通过上下文传递。
func TestManualTriggerMarker(t *testing.T) {
	ctx := context.Background()
	if etl.IsManualTrigger(ctx) {
		t.Fatal("普通上下文不应被标记为手动触发")
	}
	marked := etl.WithManualTrigger(ctx)
	if !etl.IsManualTrigger(marked) {
		t.Fatal("手动触发标记应生效")
	}
	if !etl.IsManualTrigger(context.WithValue(marked, struct{}{}, "x")) {
		t.Fatal("手动触发标记应随上下文派生传递")
	}
}
