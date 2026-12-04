//go:build live

// 真实网络冒烟测试：cvelistV5 增量窗口。
//
// 只在显式加 -tags live 时编译运行（默认测试不联网）：
//
//	go test -tags live ./internal/etl/adapters/cvelistv5/ -run Live -v -timeout 15m
//
// 目的：确认适配器对**上游真实响应**（增量清单形状、记录直链、时间戳格式）
// 的理解没有走样 —— 之前的用例全部基于 fixture，无法发现上游改版。
package cvelistv5_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/cvelistv5"
)

// TestLiveFetchRecentWindow 抓取最近 3 小时的增量窗口，检查记录形状与游标推进。
func TestLiveFetchRecentWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	a := cvelistv5.New("", nil, "")
	cur := etl.Cursor{LastModified: time.Now().UTC().Add(-3 * time.Hour)}

	batch, err := a.Fetch(ctx, cur)
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}
	if len(batch.Records) == 0 {
		t.Fatalf("最近 3 小时没有抓到任何 CVE 记录（上游返回空，或水位线筛选逻辑有问题）")
	}
	t.Logf("抓到 %d 条记录，下一轮水位线 %s", len(batch.Records), batch.Next.LastModified.Format(time.RFC3339))

	for _, rec := range batch.Records {
		if rec.Source != cvelistv5.SourceName {
			t.Fatalf("记录来源 = %q，期望 %q", rec.Source, cvelistv5.SourceName)
		}
		if !strings.HasPrefix(rec.SourceID, "CVE-") {
			t.Fatalf("源内 ID = %q，不是 CVE 编号", rec.SourceID)
		}
		if strings.TrimSpace(rec.Vulnerability.PrimaryID) == "" {
			t.Fatalf("记录 %s 的 PrimaryID 为空", rec.SourceID)
		}
		if len(rec.Raw) == 0 {
			t.Fatalf("记录 %s 没有保留原始 JSON", rec.SourceID)
		}
	}

	if !batch.Next.LastModified.After(cur.LastModified) {
		t.Fatalf("水位线没有前进：%s → %s", cur.LastModified, batch.Next.LastModified)
	}
	if got := batch.Next.Extra["failed_ids"]; got != "" {
		t.Fatalf("本轮有记录失败：%s", got)
	}
}

// TestLiveParseSeverityDistribution 检查真实记录里 CVSS 与受影响产品能被解析出来。
//
// 只做存在性与取值合法性检查：上游数据本身可能缺 CVSS（新分配的 CVE 常见），
// 因此不要求每条都有分数。
func TestLiveParseSeverityDistribution(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	adapter := cvelistv5.New("", nil, "")
	batch, err := adapter.Fetch(ctx, etl.Cursor{LastModified: time.Now().UTC().Add(-12 * time.Hour)})
	if err != nil {
		t.Fatalf("真实上游抓取失败：%v", err)
	}

	var withCVSS, withProducts int
	for _, rec := range batch.Records {
		if rec.Vulnerability.CVSSv3Score != nil {
			withCVSS++
			if s := *rec.Vulnerability.CVSSv3Score; s < 0 || s > 10 {
				t.Fatalf("记录 %s 的 CVSS 分数越界：%v", rec.SourceID, s)
			}
			if sev := rec.Vulnerability.Severity; sev == "" {
				t.Fatalf("记录 %s 有 CVSS 分数但没有 severity", rec.SourceID)
			}
		}
		if len(rec.Affected) > 0 {
			withProducts++
			for _, ap := range rec.Affected {
				if strings.TrimSpace(ap.Product) == "" {
					t.Fatalf("记录 %s 的受影响产品没有 product 字段", rec.SourceID)
				}
				if strings.TrimSpace(ap.VersionRangeRaw) == "" {
					t.Fatalf("记录 %s 的受影响产品没有 version_range_raw", rec.SourceID)
				}
			}
		}
	}
	t.Logf("最近 12 小时 %d 条：带 CVSS %d 条，带受影响产品 %d 条",
		len(batch.Records), withCVSS, withProducts)

	if len(batch.Records) > 0 && withProducts == 0 {
		t.Errorf("一条受影响产品都没解析出来，CPE 解析口径可能已与上游不符")
	}
}

// 确认 domain 包在本文件的引用不被误删（SourceRecord 类型来自 domain）。
var _ domain.SourceRecord
