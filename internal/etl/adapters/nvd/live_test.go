//go:build live

// 真实网络冒烟测试：NVD API 2.0 增量窗口。
//
//	go test -tags live ./internal/etl/adapters/nvd/ -run Live -v -timeout 15m
//
// 目的：确认窗口参数（lastModStartDate/lastModEndDate）、分页字段名、
// 时间戳格式与真实上游一致。无 API Key 时 NVD 限速严格（5 次/30 秒），
// 因此本用例只取一个很小的窗口并限制条数。
package nvd_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/nvd"
)

// TestLiveFetchRecentWindow 抓取最近 2 小时的窗口（最多 1 页）。
func TestLiveFetchRecentWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	a := nvd.New("", nil, "", "")
	a.MaxRecords = 200 // 只取第一页，避免无 Key 时限流等待

	cur := etl.Cursor{LastModified: time.Now().UTC().Add(-2 * time.Hour)}
	batch, err := a.Fetch(ctx, cur)
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	if len(batch.Records) == 0 {
		t.Fatalf("最近 2 小时没有抓到任何 NVD 记录")
	}
	t.Logf("抓到 %d 条记录，水位线 %s，下一窗起点 %q，more=%q",
		len(batch.Records), batch.Next.LastModified.Format(time.RFC3339),
		batch.Next.Extra["next_start"], batch.Next.Extra["more"])

	for _, rec := range batch.Records {
		if rec.Source != nvd.SourceName {
			t.Fatalf("记录来源 = %q，期望 %q", rec.Source, nvd.SourceName)
		}
		if !strings.HasPrefix(rec.SourceID, "CVE-") {
			t.Fatalf("源内 ID = %q，不是 CVE 编号", rec.SourceID)
		}
		if rec.Vulnerability.PrimaryID == "" {
			t.Fatalf("记录 %s 的 PrimaryID 为空", rec.SourceID)
		}
		if rec.Vulnerability.PublishedAt == nil && rec.Vulnerability.ModifiedAt == nil {
			t.Fatalf("记录 %s 既没有发布时间也没有修改时间", rec.SourceID)
		}
		if len(rec.Raw) == 0 {
			t.Fatalf("记录 %s 没有保留原始 JSON", rec.SourceID)
		}
	}

	if !batch.Next.LastModified.After(cur.LastModified) {
		t.Fatalf("水位线没有前进：%s → %s", cur.LastModified, batch.Next.LastModified)
	}
}
