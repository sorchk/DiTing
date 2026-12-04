package etl_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

// windowAdapter 是会按窗口推进的假适配器：
// 每轮返回一个批次，并用 Next.Extra["more"] / ["next_start"] 告诉管线还有后续窗口。
type windowAdapter struct {
	name    string
	batches []etl.Batch
	cursors []etl.Cursor
	// onFetch 在每轮抓取前被调用（用于取消 ctx、注入错误）。
	onFetch func(round int)
}

func (w *windowAdapter) Name() string { return w.name }

func (w *windowAdapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	w.cursors = append(w.cursors, cur)
	if w.onFetch != nil {
		w.onFetch(len(w.cursors) - 1)
	}
	if err := ctx.Err(); err != nil {
		return etl.Batch{}, err
	}
	if len(w.batches) == 0 {
		return etl.Batch{}, nil
	}
	b := w.batches[0]
	w.batches = w.batches[1:]
	return b, nil
}

// moreBatch 构造一个"还有后续窗口"的批次。
func moreBatch(source, sourceID, primaryID, nextStart string) etl.Batch {
	rec := newRecord(source, sourceID, primaryID)
	next := etl.Cursor{Extra: map[string]string{"more": "true", "next_start": nextStart}}
	return etl.Batch{Records: []domain.SourceRecord{rec}, Next: next}
}

// lastBatch 构造一个"没有后续窗口"的批次。
func lastBatch(source, sourceID, primaryID string) etl.Batch {
	rec := newRecord(source, sourceID, primaryID)
	return etl.Batch{Records: []domain.SourceRecord{rec}, Next: etl.Cursor{}}
}

// readCursor 读取 sync_state 里持久化的游标。
func readCursor(t *testing.T, pool *pgxpool.Pool, source string) etl.Cursor {
	t.Helper()
	var payload []byte
	if err := pool.QueryRow(context.Background(),
		`SELECT cursor FROM sync_state WHERE source = $1`, source).Scan(&payload); err != nil {
		t.Fatalf("读取游标失败：%v", err)
	}
	var cur etl.Cursor
	if len(payload) > 0 {
		if err := json.Unmarshal(payload, &cur); err != nil {
			t.Fatalf("解析游标失败：%v", err)
		}
	}
	return cur
}

// TestRun_LoopsWindowsUntilMoreFalse 窗口循环：适配器连续返回 3 个窗口
// （more=true → true → 假），管线应抓取 3 轮、全部记录入库、游标停在最后一轮。
func TestRun_LoopsWindowsUntilMoreFalse(t *testing.T) {
	pool := newTestPool(t)
	ad := &windowAdapter{
		name: "win",
		batches: []etl.Batch{
			moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000"),
			moreBatch("win", "W-2", "CVE-2024-0002", "2024-03-01T00:00:00.000"),
			lastBatch("win", "W-3", "CVE-2024-0003"),
		},
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	res, err := p.Run(context.Background(), "win")
	if err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if len(ad.cursors) != 3 {
		t.Fatalf("期望抓取 3 轮，实际 %d 轮", len(ad.cursors))
	}
	if res.Fetched != 3 || res.Upserted != 3 || res.Failed != 0 {
		t.Fatalf("统计不对：fetched=%d upserted=%d failed=%d", res.Fetched, res.Upserted, res.Failed)
	}
	mustCount(t, pool, 3, `SELECT count(*) FROM vulnerabilities`)
	cur := readCursor(t, pool, "win")
	if cur.Extra["more"] == "true" {
		t.Fatalf("最终游标不应再标记 more，实际 %#v", cur.Extra)
	}
}

// TestRun_PersistsCursorAfterEachWindow 每轮结束立即持久化游标：
// 第 2 轮抓取时读库，应已能看到第 1 轮写入的游标。
func TestRun_PersistsCursorAfterEachWindow(t *testing.T) {
	pool := newTestPool(t)
	var cursorAfterFirst etl.Cursor
	ad := &windowAdapter{
		name: "win",
		batches: []etl.Batch{
			moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000"),
			lastBatch("win", "W-2", "CVE-2024-0002"),
		},
	}
	ad.onFetch = func(round int) {
		if round == 1 {
			cursorAfterFirst = readCursor(t, pool, "win")
		}
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	if _, err := p.Run(context.Background(), "win"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if cursorAfterFirst.Extra["next_start"] != "2024-02-01T00:00:00.000" {
		t.Fatalf("第 2 轮开始时应已持久化第 1 轮游标，实际 %#v", cursorAfterFirst.Extra)
	}
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities WHERE primary_id = 'CVE-2024-0001'`)
}

// TestRun_StopsOnContextCancel 上下文取消：停止循环、标记失败、
// 已完成轮次的数据保留。
func TestRun_StopsOnContextCancel(t *testing.T) {
	pool := newTestPool(t)
	ctx, cancel := context.WithCancel(context.Background())
	ad := &windowAdapter{
		name: "win",
		batches: []etl.Batch{
			moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000"),
			lastBatch("win", "W-2", "CVE-2024-0002"),
		},
	}
	ad.onFetch = func(round int) {
		if round == 1 {
			cancel()
		}
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	_, err := p.Run(ctx, "win")
	if err == nil {
		t.Fatal("取消后应返回错误")
	}
	if got := mustText(t, pool, `SELECT status FROM sync_runs WHERE source = 'win' ORDER BY id DESC LIMIT 1`); got != "failed" {
		t.Fatalf("期望 sync_runs.status=failed，实际 %q", got)
	}
	mustCount(t, pool, 1, `SELECT count(*) FROM vulnerabilities WHERE primary_id = 'CVE-2024-0001'`)
}

// TestRun_IterationLimitFails 迭代上限触达：按失败处理，不得无限循环。
func TestRun_IterationLimitFails(t *testing.T) {
	pool := newTestPool(t)
	ad := &windowAdapter{
		name: "win",
		batches: []etl.Batch{
			moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000"),
			moreBatch("win", "W-2", "CVE-2024-0002", "2024-03-01T00:00:00.000"),
			moreBatch("win", "W-3", "CVE-2024-0003", "2024-04-01T00:00:00.000"),
		},
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})
	p.MaxWindows = 2

	_, err := p.Run(context.Background(), "win")
	if err == nil {
		t.Fatal("达到迭代上限应返回错误")
	}
	if len(ad.cursors) != 2 {
		t.Fatalf("期望恰好抓取 2 轮（上限），实际 %d 轮", len(ad.cursors))
	}
	if got := mustText(t, pool, `SELECT status FROM sync_runs WHERE source = 'win' ORDER BY id DESC LIMIT 1`); got != "failed" {
		t.Fatalf("期望 sync_runs.status=failed，实际 %q", got)
	}
}

// TestRun_CarriesNextStartBetweenWindows 下一轮收到的游标要带上本轮的 next_start。
func TestRun_CarriesNextStartBetweenWindows(t *testing.T) {
	pool := newTestPool(t)
	ad := &windowAdapter{
		name: "win",
		batches: []etl.Batch{
			moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000"),
			lastBatch("win", "W-2", "CVE-2024-0002"),
		},
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	if _, err := p.Run(context.Background(), "win"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if len(ad.cursors) != 2 {
		t.Fatalf("期望抓取 2 轮，实际 %d 轮", len(ad.cursors))
	}
	if got := ad.cursors[1].Extra["next_start"]; got != "2024-02-01T00:00:00.000" {
		t.Fatalf("第 2 轮游标应带上 next_start=2024-02-01T00:00:00.000，实际 %q", got)
	}
}

// TestRun_MergesExtraAcrossWindows 跨轮的 Extra 键（失败 ID、跳过计数）要
// 原样传给下一轮并落库 —— 管线的职责是"不丢"，具体怎么合并由适配器决定
// （NVD 适配器把 failed_ids 追加、skipped_count 取本轮值）。
func TestRun_MergesExtraAcrossWindows(t *testing.T) {
	pool := newTestPool(t)
	first := moreBatch("win", "W-1", "CVE-2024-0001", "2024-02-01T00:00:00.000")
	first.Next.Extra["failed_ids"] = "CVE-2024-9001"
	first.Next.Extra["skipped_count"] = "1"

	second := lastBatch("win", "W-2", "CVE-2024-0002")
	second.Next.Extra = map[string]string{
		"failed_ids":    "CVE-2024-9001,CVE-2024-9002", // 适配器按约定合并后的结果
		"skipped_count": "2",
	}

	ad := &windowAdapter{name: "win", batches: []etl.Batch{first, second}}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	if _, err := p.Run(context.Background(), "win"); err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if len(ad.cursors) != 2 {
		t.Fatalf("期望抓取 2 轮，实际 %d 轮", len(ad.cursors))
	}
	// 第 2 轮必须收到第 1 轮透传的 Extra（管线不能把游标字段丢掉）。
	if got := ad.cursors[1].Extra["failed_ids"]; got != "CVE-2024-9001" {
		t.Fatalf("第 2 轮游标应带上第 1 轮的 failed_ids，实际 %q", got)
	}
	if got := ad.cursors[1].Extra["skipped_count"]; got != "1" {
		t.Fatalf("第 2 轮游标应带上第 1 轮的 skipped_count，实际 %q", got)
	}
	// 最终落库的游标 = 最后一轮的 Next（原样持久化）。
	cur := readCursor(t, pool, "win")
	if cur.Extra["failed_ids"] != "CVE-2024-9001,CVE-2024-9002" {
		t.Fatalf("期望落库游标保留合并后的失败 ID，实际 %q", cur.Extra["failed_ids"])
	}
	if cur.Extra["skipped_count"] != "2" {
		t.Fatalf("期望落库游标跳过计数为 2，实际 %q", cur.Extra["skipped_count"])
	}
}

// TestRun_SingleBatchSourceUnchanged 不产生 "more" 的来源只循环一次。
func TestRun_SingleBatchSourceUnchanged(t *testing.T) {
	pool := newTestPool(t)
	ad := &windowAdapter{
		name:    "single",
		batches: []etl.Batch{lastBatch("single", "S-1", "CVE-2024-0100")},
	}
	p := etl.NewPipeline(pool, []etl.Adapter{ad})

	res, err := p.Run(context.Background(), "single")
	if err != nil {
		t.Fatalf("同步失败：%v", err)
	}
	if len(ad.cursors) != 1 {
		t.Fatalf("期望只抓取 1 轮，实际 %d 轮", len(ad.cursors))
	}
	if res.Upserted != 1 {
		t.Fatalf("期望入库 1 条，实际 %d", res.Upserted)
	}
	if got := mustText(t, pool, `SELECT status FROM sync_runs WHERE source = 'single' ORDER BY id DESC LIMIT 1`); got != "ok" {
		t.Fatalf("期望 sync_runs.status=ok，实际 %q", got)
	}
}
