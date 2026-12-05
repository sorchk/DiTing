//go:build live

// 真实网络冒烟测试：AVD（阿里云漏洞库）列表页。
//
//	go test -tags live ./internal/etl/adapters/avd/ -run Live -v -timeout 5m
//
// 目的：确认站点地址、列表页结构与解析规则与真实上游一致。
// 该站点的详情/分页列表有反爬保护，本适配器只取首页表格，
// 因此冒烟只验证首页这一条路径。
package avd_test

import (
	"context"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/avd"
)

// TestLiveFetchHomePage 抓取真实 AVD 首页并解析。
func TestLiveFetchHomePage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	a := avd.New("", nil, "")
	batch, err := a.Fetch(ctx, etl.Cursor{})
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	t.Logf("抓取说明：%q", batch.Next.Extra["avd_note"])

	if len(batch.Records) == 0 {
		t.Skipf("本次没有解析出记录（站点可能改版或触发了反爬）：%q", batch.Next.Extra["avd_note"])
	}

	var withCVE, withCWE, withDate int
	for _, rec := range batch.Records {
		if len(rec.Vulnerability.CWEIDs) > 0 {
			withCWE++
		}
		if rec.Vulnerability.PublishedAt != nil {
			withDate++
		}
		if rec.Vulnerability.PrimaryID != rec.SourceID {
			withCVE++
		}
	}
	t.Logf("解析出 %d 条：关联 CVE %d 条 / 有 CWE %d 条 / 有日期 %d 条",
		len(batch.Records), withCVE, withCWE, withDate)

	if withDate == 0 {
		t.Fatalf("一条日期都没解析出来，页面结构可能已变化")
	}
}
