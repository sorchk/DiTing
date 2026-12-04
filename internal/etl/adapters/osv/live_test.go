//go:build live

// 真实网络冒烟测试：OSV 生态全量包。
//
//	go test -tags live ./internal/etl/adapters/osv/ -run Live -v -timeout 20m
//
// 目的：确认生态包地址、zip 结构与 advisory JSON 形状与真实上游一致。
// Go 生态包约 13 MB，是主流生态里最小的一个，用它做真实解析冒烟。
package osv_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/osv"
)

// TestLiveFetchGoEcosystem 下载并解析 Go 生态全量包。
func TestLiveFetchGoEcosystem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	a := osv.New("", nil, []string{"Go"}, "")
	batch, err := a.Fetch(ctx, etl.Cursor{})
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	if failed := batch.Next.Extra["failed_ids"]; failed != "" {
		t.Fatalf("Go 生态包下载或打开失败（failed_ids=%s）", failed)
	}
	if len(batch.Records) == 0 {
		t.Fatalf("Go 生态包里没有解析出任何 advisory")
	}
	t.Logf("解析出 %d 条 advisory，跳过 %q 条", len(batch.Records), batch.Next.Extra["skipped_count"])

	var withAlias, withProducts int
	for _, rec := range batch.Records {
		if rec.Source != osv.SourceName {
			t.Fatalf("记录来源 = %q，期望 %q", rec.Source, osv.SourceName)
		}
		if rec.SourceID == "" {
			t.Fatalf("有 advisory 没有源内 ID")
		}
		if rec.Vulnerability.PrimaryID == "" {
			t.Fatalf("advisory %s 的 PrimaryID 为空", rec.SourceID)
		}
		if len(rec.Vulnerability.RefURLs) > 0 {
			withAlias++
		}
		if len(rec.Affected) > 0 {
			withProducts++
			for _, ap := range rec.Affected {
				if ap.Ecosystem == "" {
					t.Fatalf("advisory %s 的受影响包没有生态", rec.SourceID)
				}
				if ap.Product == "" {
					t.Fatalf("advisory %s 的受影响包没有产品名", rec.SourceID)
				}
				if ap.VersionRangeRaw == "" {
					t.Fatalf("advisory %s 的受影响包没有 version_range_raw", rec.SourceID)
				}
			}
		}
	}
	t.Logf("其中带参考链接 %d 条、带受影响包 %d 条", withAlias, withProducts)

	if withProducts == 0 {
		t.Errorf("一条受影响包都没解析出来，ranges 解析口径可能已与上游不符")
	}

	// 至少有一条记录的 PrimaryID 是 GO- 家族编号（OSV Go 生态的本源编号）。
	var goID int
	for _, rec := range batch.Records {
		if strings.HasPrefix(rec.Vulnerability.PrimaryID, "GO-") {
			goID++
		}
	}
	if goID == 0 {
		t.Errorf("没有一条记录的主 ID 是 GO- 家族编号")
	}
	t.Logf("其中 GO- 家族主 ID %d 条", goID)
}
