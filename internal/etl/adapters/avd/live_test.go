//go:build live

// 真实网络冒烟测试：AVD（阿里云漏洞库）列表页。
//
//	go test -tags live ./internal/etl/adapters/avd/ -run Live -v -timeout 5m
//
// 目的：确认站点地址、风控签名、列表页结构与解析规则与真实上游一致。
// 站点的列表页/详情页挂阿里云风控，未签名的请求只会拿到挑战页，
// 本适配器用同目录 waf 包现算签名，因此冒烟能验证整条链路。
package avd_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/avd"
)

// TestLiveFetchNVDList 抓取真实 AVD 的 /nvd/list（每行以 CVE 编号开头）。
func TestLiveFetchNVDList(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	a := avd.New("", nil, "")
	a.PagesPerWindow = 2
	batch, err := a.Fetch(ctx, etl.Cursor{})
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	t.Logf("抓取说明：%q", batch.Next.Extra["avd_note"])

	if len(batch.Records) == 0 {
		t.Skipf("本次没有解析出记录（站点可能改版或触发了反爬）：%q", batch.Next.Extra["avd_note"])
	}

	var withCVE, withCWE, withDate, withScore int
	for _, rec := range batch.Records {
		if strings.HasPrefix(rec.Vulnerability.PrimaryID, "CVE-") {
			withCVE++
		}
		if len(rec.Vulnerability.CWEIDs) > 0 {
			withCWE++
		}
		if rec.Vulnerability.PublishedAt != nil {
			withDate++
		}
		if rec.Vulnerability.CVSSv3Score != nil {
			withScore++
		}
	}
	t.Logf("解析出 %d 条：CVE 主编号 %d / 有 CWE %d / 有日期 %d / 有评分 %d",
		len(batch.Records), withCVE, withCWE, withDate, withScore)

	if withDate == 0 {
		t.Fatalf("一条日期都没解析出来，页面结构可能已变化")
	}
	if withCVE == 0 {
		t.Fatalf("一条 CVE 主编号都没解析出来，页面结构可能已变化")
	}
}

// TestLiveFetchNonNVDList 抓取真实 AVD 的 /nonvd/list（每行以 AVD 编号开头）。
func TestLiveFetchNonNVDList(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	a := avd.New("", nil, "")
	a.PagesPerWindow = 2
	// 用游标切到 nonvd 列表（"avd_list" 是适配器的游标键）。
	batch, err := a.Fetch(ctx, etl.Cursor{Extra: map[string]string{"avd_list": "nonvd"}})
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	t.Logf("抓取说明：%q", batch.Next.Extra["avd_note"])

	if len(batch.Records) == 0 {
		t.Skipf("本次没有解析出记录（站点可能改版或触发了反爬）：%q", batch.Next.Extra["avd_note"])
	}

	var withCVE int
	for _, rec := range batch.Records {
		if !strings.HasPrefix(rec.SourceID, "AVD-") {
			t.Fatalf("来源编号应是 AVD 编号，实际 %q", rec.SourceID)
		}
		if !strings.HasPrefix(rec.Vulnerability.PrimaryID, "CVE-") &&
			!strings.HasPrefix(rec.Vulnerability.PrimaryID, "AVD-") {
			t.Fatalf("主编号应是 CVE 或 AVD 编号，实际 %q", rec.Vulnerability.PrimaryID)
		}
		if strings.HasPrefix(rec.Vulnerability.PrimaryID, "CVE-") {
			withCVE++
		}
	}
	t.Logf("解析出 %d 条，其中标题带 CVE 的 %d 条，示例：%s / %s / %s",
		len(batch.Records), withCVE, batch.Records[0].SourceID,
		batch.Records[0].Vulnerability.PrimaryID, batch.Records[0].Vulnerability.Title)
}
