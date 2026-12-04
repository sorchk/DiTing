//go:build live

// 真实网络端到端：cvelistV5 增量窗口 → 归一化 → 落库。
//
//	go test -tags live ./internal/etl/ -run Live -v -timeout 20m
//
// 与 internal/api/smoke_test.go 的区别：那条链路用假适配器，只验证装配；
// 这条用**真实上游数据**跑完整写入路径（归一化、合并、受影响产品、别名派生），
// 能发现"fixture 与上游真实形态不符"的问题（本轮就是这样发现了
// product 缺失时未用 packageName 兜底、导致受影响行没有产品名的缺陷）。
package etl_test

import (
	"context"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/cvelistv5"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// TestLivePipelineCvelistV5RecentWindow 用真实增量窗口跑完整管线并检查落库结果。
func TestLivePipelineCvelistV5RecentWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}

	// 预置一个"上一轮刚同步过"的游标：管线只抓最近 1 小时的增量，
	// 避免冷启动拉全量清单里的全部条目。
	watermark := time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339)
	if _, err := pool.Exec(ctx, `
		INSERT INTO sync_state (source, cursor, last_success_at, last_status)
		VALUES ($1, jsonb_build_object('last_modified', $2::text), NOW(), 'ok')`,
		cvelistv5.SourceName, watermark); err != nil {
		t.Fatalf("预置游标失败：%v", err)
	}

	p := etl.NewPipeline(pool, []etl.Adapter{cvelistv5.New("", nil, "")})
	res, err := p.Run(ctx, cvelistv5.SourceName)
	if err != nil {
		t.Fatalf("真实数据同步失败：%v", err)
	}
	if res.Fetched == 0 {
		t.Fatalf("最近 1 小时没有抓到记录")
	}
	if res.Upserted == 0 {
		t.Fatalf("抓到 %d 条但一条都没入库", res.Fetched)
	}
	t.Logf("管线结果：抓取 %d 条，入库 %d 条，失败 %d 条", res.Fetched, res.Upserted, res.Failed)

	if res.Failed != 0 {
		t.Errorf("有 %d 条入库失败", res.Failed)
	}

	// 1) 漏洞主表有数据，且主 ID 是 CVE 编号。
	var vulns, badPrimary int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE primary_id NOT LIKE 'CVE-%')
		FROM vulnerabilities`).Scan(&vulns, &badPrimary); err != nil {
		t.Fatalf("统计漏洞表失败：%v", err)
	}
	if vulns == 0 {
		t.Fatalf("vulnerabilities 表没有数据")
	}
	if badPrimary != 0 {
		t.Errorf("有 %d 条漏洞的主 ID 不是 CVE 编号", badPrimary)
	}

	// 2) 受影响产品必须都有产品名（空 product 的行检索不到，等于脏数据）。
	var products, emptyProduct int
	if err := pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE product = '')
		FROM affected_products`).Scan(&products, &emptyProduct); err != nil {
		t.Fatalf("统计受影响产品失败：%v", err)
	}
	if products == 0 {
		t.Fatalf("affected_products 表没有数据")
	}
	if emptyProduct != 0 {
		t.Errorf("有 %d 行受影响产品的 product 为空", emptyProduct)
	}

	// 3) 原始 JSON 必须保留（导出与追溯要用）。
	var noRaw int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vulnerability_sources WHERE raw IS NULL`).Scan(&noRaw); err != nil {
		t.Fatalf("统计来源表失败：%v", err)
	}
	if noRaw != 0 {
		t.Errorf("有 %d 条来源记录没有原始 JSON", noRaw)
	}

	// 4) 本轮同步必须留下 ok 的运行记录，且游标前进。
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM sync_runs WHERE source = $1
		ORDER BY started_at DESC LIMIT 1`, cvelistv5.SourceName).Scan(&status); err != nil {
		t.Fatalf("读取同步记录失败：%v", err)
	}
	if status != "ok" {
		t.Errorf("最近一次同步状态 = %q，期望 ok", status)
	}
	var cursorAfter string
	if err := pool.QueryRow(ctx, `SELECT cursor->>'last_modified' FROM sync_state WHERE source = $1`,
		cvelistv5.SourceName).Scan(&cursorAfter); err != nil {
		t.Fatalf("读取游标失败：%v", err)
	}
	if cursorAfter == "" || cursorAfter == watermark {
		t.Errorf("游标没有前进：%q", cursorAfter)
	}
	t.Logf("落库 %d 条漏洞、%d 行受影响产品；新游标 %s", vulns, products, cursorAfter)
}
