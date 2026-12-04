package search

import (
	"context"
	"fmt"
	"os"
	"sort"
	"testing"
	"time"
)

// benchEnabled 判断是否启用基准测试。
//
// 默认关闭：基准测试会写入 1000 条漏洞并跑 200 次查询，
// 属于显式的性能验证动作，需要开发者主动开启。
func benchEnabled() bool {
	for _, key := range []string{"DITING_BENCH", "TIANSHU_BENCH"} {
		if os.Getenv(key) == "1" {
			return true
		}
	}
	return false
}

// TestSearchP95 检索性能基准：造 1000 条漏洞 + 100 个别名，循环 200 次查询，断言 P95 ≤ 500ms。
func TestSearchP95(t *testing.T) {
	if !benchEnabled() {
		t.Skip("设置 DITING_BENCH=1 后运行性能基准")
	}

	pool := newSearchPool(t)
	ctx := context.Background()

	// 100 个别名与 100 个产品。
	for i := 0; i < 100; i++ {
		product := fmt.Sprintf("product-%03d", i)
		alias := fmt.Sprintf("product%03d", i)
		seedAlias(t, pool, alias, "vendor", product)
	}
	// 1000 条漏洞，每条挂在某个产品上。
	for i := 0; i < 1000; i++ {
		product := fmt.Sprintf("product-%03d", i%100)
		seed(t, pool, vulnFixture{
			PrimaryID:   fmt.Sprintf("CVE-2024-%06d", i),
			Title:       fmt.Sprintf("漏洞标题 %d", i),
			Description: fmt.Sprintf("漏洞描述 %d，涉及组件 %s", i, product),
			Severity:    "high",
			CVSS:        f64(float64(5 + i%5)),
			Published:   tm("2024-01-01T00:00:00Z"),
			Vendor:      "vendor",
			Product:     product,
			VersionFrom: "1.0",
			VersionTo:   "1.9",
			VersionEnd:  true,
		})
	}

	svc := New(pool)

	// 预热一次，避免首次执行把连接建立等开销算进统计。
	if _, err := svc.Search(ctx, Query{SoftwareName: "product000"}); err != nil {
		t.Fatalf("预热检索失败：%v", err)
	}

	const rounds = 200
	durations := make([]time.Duration, 0, rounds)
	for i := 0; i < rounds; i++ {
		alias := fmt.Sprintf("product%03d", i%100)
		start := time.Now()
		res, err := svc.Search(ctx, Query{SoftwareName: alias, PageSize: 20})
		if err != nil {
			t.Fatalf("检索失败：%v", err)
		}
		durations = append(durations, time.Since(start))
		if res.Total == 0 {
			t.Fatalf("第 %d 次查询命中 0 条", i)
		}
	}

	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p95 := durations[int(float64(len(durations))*0.95)-1]
	t.Logf("检索耗时：p50=%v p95=%v max=%v",
		durations[len(durations)/2], p95, durations[len(durations)-1])
	if p95 > 500*time.Millisecond {
		t.Errorf("P95 = %v，超过 500ms 阈值", p95)
	}
}
