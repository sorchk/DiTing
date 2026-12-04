package etl_test

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/etl"
)

// archiveFixtureDir 是 cvelistV5 适配器的记录夹具目录（复用真实上游形状的记录）。
const archiveFixtureDir = "adapters/cvelistv5/testdata"

// buildZip 把若干条目打成一个 zip 归档（返回字节流）。
func buildZip(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	// 固定顺序，保证归档内容稳定。
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("创建归档条目 %s 失败：%v", name, err)
		}
		if _, err := w.Write(entries[name]); err != nil {
			t.Fatalf("写入归档条目 %s 失败：%v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("关闭归档失败：%v", err)
	}
	return buf.Bytes()
}

// loadArchiveFixture 读取一条记录夹具。
func loadArchiveFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(archiveFixtureDir, name))
	if err != nil {
		t.Fatalf("读取夹具 %s 失败：%v", name, err)
	}
	return raw
}

// countRows 统计指定表里的行数。
func countRows(t *testing.T, pool *pgxpool.Pool, table string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		t.Fatalf("统计表 %s 行数失败：%v", table, err)
	}
	return n
}

// TestImport_ArchiveIsIdempotent 验证同一份归档重复导入时行数不变（可重入）。
func TestImport_ArchiveIsIdempotent(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	archive := buildZip(t, map[string][]byte{
		"CVE-2024-0001.json": loadArchiveFixture(t, "cve-2024-0001.json"),
		"CVE-2024-0006.json": loadArchiveFixture(t, "cve-2024-0006.json"),
	})

	first, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("首次导入失败：%v", err)
	}
	if first.Total != 2 {
		t.Errorf("首次导入 Total = %d，期望 2", first.Total)
	}
	if first.Inserted != 2 {
		t.Errorf("首次导入 Inserted = %d，期望 2", first.Inserted)
	}
	if first.Failed != 0 {
		t.Errorf("首次导入 Failed = %d，期望 0", first.Failed)
	}

	vulnsAfterFirst := countRows(t, pool, "vulnerabilities")
	affectedAfterFirst := countRows(t, pool, "affected_products")
	sourcesAfterFirst := countRows(t, pool, "vulnerability_sources")
	if vulnsAfterFirst == 0 || affectedAfterFirst == 0 {
		t.Fatalf("首次导入没有落库：vulnerabilities=%d affected_products=%d",
			vulnsAfterFirst, affectedAfterFirst)
	}

	second, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("二次导入失败：%v", err)
	}
	if second.Total != 2 {
		t.Errorf("二次导入 Total = %d，期望 2", second.Total)
	}
	if second.Inserted != 0 {
		t.Errorf("二次导入 Inserted = %d，期望 0（应全部命中已有记录）", second.Inserted)
	}
	if second.Updated != 2 {
		t.Errorf("二次导入 Updated = %d，期望 2", second.Updated)
	}

	if got := countRows(t, pool, "vulnerabilities"); got != vulnsAfterFirst {
		t.Errorf("二次导入后 vulnerabilities 行数 = %d，期望不变（%d）", got, vulnsAfterFirst)
	}
	if got := countRows(t, pool, "affected_products"); got != affectedAfterFirst {
		t.Errorf("二次导入后 affected_products 行数 = %d，期望不变（%d）", got, affectedAfterFirst)
	}
	if got := countRows(t, pool, "vulnerability_sources"); got != sourcesAfterFirst {
		t.Errorf("二次导入后 vulnerability_sources 行数 = %d，期望不变（%d）", got, sourcesAfterFirst)
	}
}

// TestImport_NestedZipArchive 验证双层 zip（上游资产是 .zip.zip）能被导入。
func TestImport_NestedZipArchive(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	inner := buildZip(t, map[string][]byte{
		"CVE-2024-0002.json": loadArchiveFixture(t, "cve-2024-0002.json"),
		"CVE-2024-0003.json": loadArchiveFixture(t, "cve-2024-0003.json"),
	})
	outer := buildZip(t, map[string][]byte{
		"2024-01-01_all_CVEs_at_midnight.zip": inner,
	})

	stats, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(outer))
	if err != nil {
		t.Fatalf("导入双层归档失败：%v", err)
	}
	if stats.Total != 2 {
		t.Errorf("Total = %d，期望 2", stats.Total)
	}
	if stats.Inserted != 2 {
		t.Errorf("Inserted = %d，期望 2", stats.Inserted)
	}
	if got := countRows(t, pool, "vulnerabilities"); got != 2 {
		t.Errorf("vulnerabilities 行数 = %d，期望 2", got)
	}
}

// TestImport_SkipsBrokenRecords 验证坏记录只计入失败，不影响其它记录入库。
func TestImport_SkipsBrokenRecords(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	archive := buildZip(t, map[string][]byte{
		"CVE-2024-0001.json": loadArchiveFixture(t, "cve-2024-0001.json"),
		"CVE-2024-9999.json": []byte("{not json"),
	})

	stats, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("导入失败：%v", err)
	}
	if stats.Total != 2 {
		t.Errorf("Total = %d，期望 2", stats.Total)
	}
	if stats.Failed != 1 {
		t.Errorf("Failed = %d，期望 1", stats.Failed)
	}
	if stats.Inserted != 1 {
		t.Errorf("Inserted = %d，期望 1", stats.Inserted)
	}
	if got := countRows(t, pool, "vulnerabilities"); got != 1 {
		t.Errorf("vulnerabilities 行数 = %d，期望 1", got)
	}
}

// TestImport_InterruptedImport 验证导入可中断。
func TestImport_InterruptedImport(t *testing.T) {
	pool := newTestPool(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	archive := buildZip(t, map[string][]byte{
		"CVE-2024-0001.json": loadArchiveFixture(t, "cve-2024-0001.json"),
	})
	if _, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(archive)); err == nil {
		t.Fatalf("已取消的导入应当返回错误")
	}
	if got := countRows(t, pool, "vulnerabilities"); got != 0 {
		t.Errorf("中断后 vulnerabilities 行数 = %d，期望 0", got)
	}
}

// TestImport_RecordsSyncRun 验证归档导入会登记 sync_runs（可观测）。
func TestImport_RecordsSyncRun(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	archive := buildZip(t, map[string][]byte{
		"CVE-2024-0001.json": loadArchiveFixture(t, "cve-2024-0001.json"),
	})
	if _, err := etl.ImportCVEArchive(ctx, pool, bytes.NewReader(archive)); err != nil {
		t.Fatalf("导入失败：%v", err)
	}
	var fetched, upserted, failed int
	var status string
	err := pool.QueryRow(ctx,
		`SELECT status, fetched, upserted, failed FROM sync_runs WHERE source = 'cvelistv5' ORDER BY id DESC LIMIT 1`).
		Scan(&status, &fetched, &upserted, &failed)
	if err != nil {
		t.Fatalf("读取 sync_runs 失败：%v", err)
	}
	if status != "ok" {
		t.Errorf("sync_runs.status = %q，期望 ok", status)
	}
	if fetched != 1 || upserted != 1 || failed != 0 {
		t.Errorf("sync_runs 计数 = fetched:%d upserted:%d failed:%d，期望 1/1/0", fetched, upserted, failed)
	}
}
