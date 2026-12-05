package search

import (
	"context"
	"testing"
)

// collectExport 读取导出游标的全部行。
func collectExport(t *testing.T, svc *Service, q ExportQuery) []ExportRow {
	t.Helper()
	rows, err := svc.ExportRows(context.Background(), q)
	if err != nil {
		t.Fatalf("导出数据失败：%v", err)
	}
	defer rows.Close()

	out := make([]ExportRow, 0, 8)
	for rows.Next() {
		row, err := ScanExportRow(rows)
		if err != nil {
			t.Fatalf("读取导出行失败：%v", err)
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("读取导出行失败：%v", err)
	}
	return out
}

// TestExportRowsWithoutFilter 不带筛选时导出全部记录，并带上来源编号与受影响产品。
func TestExportRowsWithoutFilter(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-1001", Title: "导出用漏洞", Severity: "high",
		Source: "cvelistv5", SourceID: "CVE-2024-1001",
		Vendor: "f5", Product: "nginx",
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-1002", Title: "第二条", Severity: "low",
		Source: "nvd", SourceID: "CVE-2024-1002",
		Vendor: "f5", Product: "nginx",
	})

	rows := collectExport(t, svc, ExportQuery{})
	if len(rows) != 2 {
		t.Fatalf("期望 2 行，实际 %d", len(rows))
	}

	var found ExportRow
	for _, row := range rows {
		if row.PrimaryID == "CVE-2024-1001" {
			found = row
		}
	}
	if found.Title != "导出用漏洞" {
		t.Fatalf("标题不对：%q", found.Title)
	}
	if len(found.Sources) != 1 || found.Sources[0].Source != "cvelistv5" {
		t.Fatalf("来源编号不对：%+v", found.Sources)
	}
	if len(found.AffectedProducts) != 1 || found.AffectedProducts[0] != "f5:nginx" {
		t.Fatalf("受影响产品不对：%+v", found.AffectedProducts)
	}
}

// TestExportRowsFilterBySeverity 等级筛选生效。
func TestExportRowsFilterBySeverity(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)

	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-2001", Severity: "critical"})
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-2002", Severity: "low"})

	rows := collectExport(t, svc, ExportQuery{Severities: []string{"critical"}})
	if len(rows) != 1 {
		t.Fatalf("期望 1 行，实际 %d", len(rows))
	}
	if rows[0].PrimaryID != "CVE-2024-2001" {
		t.Fatalf("命中行不对：%s", rows[0].PrimaryID)
	}
}

// TestExportRowsExcludeWithdrawn 默认不含已撤回记录。
func TestExportRowsExcludeWithdrawn(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)

	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-3001", Status: "active"})
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-3002", Status: "withdrawn"})

	rows := collectExport(t, svc, ExportQuery{})
	if len(rows) != 1 {
		t.Fatalf("期望 1 行，实际 %d", len(rows))
	}
	rows = collectExport(t, svc, ExportQuery{IncludeWithdrawn: true})
	if len(rows) != 2 {
		t.Fatalf("期望 2 行，实际 %d", len(rows))
	}
}

// TestExportRowsByProduct 产品维度筛选与检索口径一致。
func TestExportRowsByProduct(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)

	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-4001", Vendor: "f5", Product: "nginx",
		VersionFrom: "1.0", VersionTo: "1.9", VersionEnd: true,
	})
	seed(t, pool, vulnFixture{
		PrimaryID: "CVE-2024-4002", Vendor: "f5", Product: "apache",
	})

	rows := collectExport(t, svc, ExportQuery{SoftwareName: "nginx"})
	if len(rows) != 1 {
		t.Fatalf("期望 1 行，实际 %d", len(rows))
	}
	if rows[0].PrimaryID != "CVE-2024-4001" {
		t.Fatalf("命中行不对：%s", rows[0].PrimaryID)
	}
}

// TestExportCount 计数与实际导出行数一致。
func TestExportCount(t *testing.T) {
	pool := newSearchPool(t)
	svc := New(pool)

	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-5001", Severity: "critical"})
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-5002", Severity: "critical"})
	seed(t, pool, vulnFixture{PrimaryID: "CVE-2024-5003", Severity: "low"})

	total, err := svc.ExportCount(context.Background(), ExportQuery{})
	if err != nil {
		t.Fatalf("计数失败：%v", err)
	}
	if total != 3 {
		t.Fatalf("期望 3，实际 %d", total)
	}

	total, err = svc.ExportCount(context.Background(), ExportQuery{Severities: []string{"critical"}})
	if err != nil {
		t.Fatalf("计数失败：%v", err)
	}
	if total != 2 {
		t.Fatalf("期望 2，实际 %d", total)
	}
}
