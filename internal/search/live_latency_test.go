//go:build live

// 真实数据检索延迟基准：用已落库的真实漏洞数据测 P95，
// 验证 PRD 的「纯工程检索 P95 ≤500ms」验收线。
//
//	go test -tags live ./internal/search/ -run LiveLatency -v -timeout 10m
package search

import (
	"context"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestLiveLatency 用真实库数据测检索延迟。
func TestLiveLatency(t *testing.T) {
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		t.Skip("未设置 DATABASE_URL")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("解析连接串失败：%v", err)
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatalf("连接数据库失败：%v", err)
	}
	defer pool.Close()

	svc := New(pool)
	ctx := context.Background()

	// 取一批真实存在的产品名作为查询词。
	rows, err := pool.Query(ctx, `
		SELECT product FROM affected_products
		 WHERE source = 'osv' AND product <> ''
		 GROUP BY product ORDER BY count(*) DESC LIMIT 40`)
	if err != nil {
		t.Fatalf("取样产品失败：%v", err)
	}
	var products []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			t.Fatalf("读取产品失败：%v", err)
		}
		products = append(products, p)
	}
	rows.Close()
	if len(products) == 0 {
		t.Skip("库里没有可用的产品名")
	}

	// 预热一次，排除连接建立与缓存冷启动。
	if _, err := svc.Search(ctx, Query{SoftwareName: products[0]}); err != nil {
		t.Fatalf("预热查询失败：%v", err)
	}

	lat := make([]time.Duration, 0, len(products))
	for _, p := range products {
		start := time.Now()
		res, err := svc.Search(ctx, Query{SoftwareName: p, Page: 1, PageSize: 20})
		if err != nil {
			t.Fatalf("查询 %q 失败：%v", p, err)
		}
		lat = append(lat, time.Since(start))
		t.Logf("%-40s 命中 %d 条 耗时 %v", p, res.Total, time.Since(start))
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p95 := lat[len(lat)*95/100]
	t.Logf("样本 %d 条，P50=%v P95=%v MAX=%v", len(lat),
		lat[len(lat)/2], p95, lat[len(lat)-1])
	if p95 > 500*time.Millisecond {
		t.Fatalf("P95 %v 超过 PRD 要求的 500ms", p95)
	}
	fmt.Println("P95:", p95)
}
