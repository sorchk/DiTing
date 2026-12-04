package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

// zipOf 把若干 JSON 条目打包成内存 zip。
func zipOf(files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// advisoryJSON 构造一条最小 OSV advisory。
func advisoryJSON(id, alias, ecosystem, product, rangeType, introduced, fixed string) string {
	aliasPart := ""
	if alias != "" {
		aliasPart = `"aliases":["` + alias + `"],`
	}
	rangesPart := ""
	if rangeType != "" {
		ev := `{"introduced":"` + introduced + `"`
		if fixed != "" {
			ev += `,"fixed":"` + fixed + `"`
		}
		ev += `}`
		rangesPart = `"ranges":[{"type":"` + rangeType + `","events":[` + ev + `]}],`
	}
	return `{"id":"` + id + `",` + aliasPart +
		`"summary":"标题 ` + id + `","details":"正文","published":"2021-12-10T00:40:56Z","modified":"2025-10-22T19:37:02.616807Z",` +
		`"database_specific":{"severity":"CRITICAL","cwe_ids":["CWE-20","CWE-400"]},` +
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H"}],` +
		`"affected":[{"package":{"name":"` + product + `","ecosystem":"` + ecosystem + `","purl":"pkg:` + ecosystem + `/x"},` +
		rangesPart + `"versions":[]}]}`
}

// newZipServer 启动一个按生态返回 zip 的测试服务器。
func newZipServer(t *testing.T, handler func(eco string) (int, []byte)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		eco := ""
		if len(parts) > 0 {
			eco = parts[0]
		}
		code, body := handler(eco)
		if code == http.StatusNotModified {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(code)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestFetch_ReadsZipEntries 读取 zip 内的 advisory。
func TestFetch_ReadsZipEntries(t *testing.T) {
	body := zipOf(map[string]string{
		"GHSA-aaaa.json": advisoryJSON("GHSA-aaaa", "", "npm", "left-pad", "", "", ""),
		"GHSA-bbbb.json": advisoryJSON("GHSA-bbbb", "", "npm", "lodash", "", "", ""),
	})
	srv := newZipServer(t, func(string) (int, []byte) { return http.StatusOK, body })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(batch.Records))
	}
	ids := map[string]bool{}
	for _, r := range batch.Records {
		ids[r.SourceID] = true
		if r.Source != "osv" {
			t.Errorf("来源标识 = %q，期望 osv", r.Source)
		}
	}
	if !ids["GHSA-aaaa"] || !ids["GHSA-bbbb"] {
		t.Fatalf("记录 ID 不对：%v", ids)
	}
}

// TestFetch_ParsesAliasesAndAffected 别名 → 规范 ID；ranges → 版本区间。
func TestFetch_ParsesAliasesAndAffected(t *testing.T) {
	body := zipOf(map[string]string{
		"GHSA-aaaa.json": advisoryJSON("GHSA-aaaa", "CVE-2024-0001", "npm", "left-pad", "", "", ""),
		"GHSA-cccc.json": advisoryJSON("GHSA-cccc", "", "Go", "example.org/x", "ECOSYSTEM", "1.0.0", "1.2.0"),
	})
	srv := newZipServer(t, func(string) (int, []byte) { return http.StatusOK, body })
	a := New(srv.URL+"/", nil, []string{"npm", "Go"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	byID := map[string]domain.SourceRecord{}
	for _, r := range batch.Records {
		byID[r.SourceID] = r
	}
	aliased, ok := byID["GHSA-aaaa"]
	if !ok {
		t.Fatalf("缺少 GHSA-aaaa")
	}
	if aliased.Vulnerability.PrimaryID != "CVE-2024-0001" {
		t.Errorf("规范 ID = %q，期望 CVE-2024-0001", aliased.Vulnerability.PrimaryID)
	}
	if aliased.Vulnerability.Severity != domain.SeverityCritical {
		t.Errorf("严重等级 = %q，期望 critical", aliased.Vulnerability.Severity)
	}
	if aliased.Vulnerability.CVSSv3Score == nil || *aliased.Vulnerability.CVSSv3Score != 10 {
		t.Errorf("CVSS v3 分数 = %v，期望 10", aliased.Vulnerability.CVSSv3Score)
	}

	ranged, ok := byID["GHSA-cccc"]
	if !ok {
		t.Fatalf("缺少 GHSA-cccc")
	}
	if len(ranged.Affected) != 1 {
		t.Fatalf("期望 1 条受影响产品，实际 %d", len(ranged.Affected))
	}
	p := ranged.Affected[0]
	if p.RangeKind != "semver" {
		t.Errorf("range_kind = %q，期望 semver", p.RangeKind)
	}
	if p.VersionStart != "1.0.0" || p.VersionEnd != "1.2.0" {
		t.Errorf("版本区间 = %q..%q，期望 1.0.0..1.2.0", p.VersionStart, p.VersionEnd)
	}
	if p.VersionRangeRaw == "" {
		t.Error("version_range_raw 不应为空")
	}
	if p.Vendor != "" {
		t.Errorf("vendor = %q，期望空串", p.Vendor)
	}
}

// TestFetch_MultipleEcosystems 多个生态各取一次。
func TestFetch_MultipleEcosystems(t *testing.T) {
	seen := map[string]int{}
	srv := newZipServer(t, func(eco string) (int, []byte) {
		seen[eco]++
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-"+eco, "", eco, "pkg", "", "", ""),
		})
	})
	a := New(srv.URL+"/", nil, []string{"npm", "Go"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(batch.Records))
	}
	if seen["npm"] != 1 || seen["Go"] != 1 {
		t.Fatalf("请求次数不对：%v", seen)
	}
}

// TestFetch_SkipsEmptyEcosystem 某生态 404 → 跳过该生态，不影响其它生态。
func TestFetch_SkipsEmptyEcosystem(t *testing.T) {
	srv := newZipServer(t, func(eco string) (int, []byte) {
		if eco == "missing" {
			return http.StatusNotFound, nil
		}
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-ok", "", eco, "pkg", "", "", ""),
		})
	})
	a := New(srv.URL+"/", nil, []string{"missing", "npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录（另一生态被跳过），实际 %d", len(batch.Records))
	}
	if batch.Next.Extra["failed_ids"] == "" {
		t.Errorf("失败生态应记入 failed_ids，实际 %#v", batch.Next.Extra)
	}
	if batch.Next.Extra["skipped_count"] == "" {
		t.Errorf("应记录 skipped_count，实际 %#v", batch.Next.Extra)
	}
}

// TestFetch_PrimaryIDPrefersCVEAlias 有 CVE 别名时用别名；没有则用自身 id。
func TestFetch_PrimaryIDPrefersCVEAlias(t *testing.T) {
	body := zipOf(map[string]string{
		"a.json": advisoryJSON("GHSA-with-cve", "CVE-2024-1111", "npm", "pkg", "", "", ""),
		"b.json": advisoryJSON("GHSA-no-cve", "", "npm", "pkg", "", "", ""),
	})
	srv := newZipServer(t, func(string) (int, []byte) { return http.StatusOK, body })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	got := map[string]string{}
	for _, r := range batch.Records {
		got[r.SourceID] = r.Vulnerability.PrimaryID
	}
	if got["GHSA-with-cve"] != "CVE-2024-1111" {
		t.Errorf("有 CVE 别名时规范 ID = %q，期望 CVE-2024-1111", got["GHSA-with-cve"])
	}
	if got["GHSA-no-cve"] != "GHSA-no-cve" {
		t.Errorf("无 CVE 别名时应回落自身 id，实际 %q", got["GHSA-no-cve"])
	}
}

// TestFetch_ETagNotModifiedReturnsEmpty 命中 304 → 空批次，且不重复下载。
func TestFetch_ETagNotModifiedReturnsEmpty(t *testing.T) {
	calls := 0
	srv := newZipServer(t, func(string) (int, []byte) {
		calls++
		return http.StatusNotModified, nil
	})
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{ETag: `"abc"`})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("期望 0 条记录，实际 %d", len(batch.Records))
	}
	if calls != 1 {
		t.Fatalf("期望请求 1 次，实际 %d 次", calls)
	}
	if batch.Next.ETag != `"abc"` {
		t.Errorf("304 时应保留 ETag，实际 %q", batch.Next.ETag)
	}
}

// TestParseOSV_RangesTypeEcosystem ECOSYSTEM → semver；GIT → unknown（不做版本过滤）。
func TestParseOSV_RangesTypeEcosystem(t *testing.T) {
	eco := advisoryJSON("GHSA-eco", "", "npm", "pkg", "ECOSYSTEM", "1.0.0", "")
	rec, err := parseAdvisory("npm", []byte(eco))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Affected[0].RangeKind != "semver" {
		t.Errorf("ECOSYSTEM 的 range_kind = %q，期望 semver", rec.Affected[0].RangeKind)
	}

	git := advisoryJSON("GHSA-git", "", "npm", "pkg", "GIT", "abc123", "")
	rec2, err := parseAdvisory("npm", []byte(git))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec2.Affected[0].RangeKind != "unknown" {
		t.Errorf("GIT 的 range_kind = %q，期望 unknown", rec2.Affected[0].RangeKind)
	}
}

// TestParseOSV_LastAffectedMapped events 里的 last_affected 落到 LastAffected。
func TestParseOSV_LastAffectedMapped(t *testing.T) {
	raw := `{"id":"GHSA-la","affected":[{"package":{"name":"pkg","ecosystem":"npm"},` +
		`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0.0","last_affected":"1.9.9"}]}]}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Affected[0].LastAffected != "1.9.9" {
		t.Errorf("LastAffected = %q，期望 1.9.9", rec.Affected[0].LastAffected)
	}
}

// TestParseOSV_CVSSV4KeepsVectorWithoutScore v4 只保留向量串、分数留空。
func TestParseOSV_CVSSV4KeepsVectorWithoutScore(t *testing.T) {
	raw := `{"id":"GHSA-v4","severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Vulnerability.CVSSv3Score != nil {
		t.Errorf("v4 不应产生 v3 分数，实际 %v", *rec.Vulnerability.CVSSv3Score)
	}
	if rec.Vulnerability.CVSSv4Vector == "" {
		t.Error("v4 向量串应被保留")
	}
}

// TestParseOSV_RangesTypeSemver type=SEMVER 与 ECOSYSTEM 一样按 semver 处理。
func TestParseOSV_RangesTypeSemver(t *testing.T) {
	raw := `{"id":"GHSA-semver","affected":[{"package":{"name":"pkg","ecosystem":"npm"},` +
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0","fixed":"1.2.0"}]}]}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Affected[0].RangeKind != "semver" {
		t.Errorf("SEMVER 的 range_kind = %q，期望 semver", rec.Affected[0].RangeKind)
	}
	if rec.Affected[0].VersionStart != "1.0.0" || rec.Affected[0].VersionEnd != "1.2.0" {
		t.Errorf("版本区间未正确落库：%+v", rec.Affected[0])
	}
}

// TestParseOSV_SeverityPrefersDatabaseSpecific 严重等级优先取 database_specific.severity。
func TestParseOSV_SeverityPrefersDatabaseSpecific(t *testing.T) {
	// database_specific 给出 CRITICAL，向量串算出的分数对应 medium。
	raw := `{"id":"GHSA-sev","database_specific":{"severity":"CRITICAL"},` +
		`"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Vulnerability.Severity != domain.SeverityCritical {
		t.Errorf("严重等级 = %q，期望 critical（优先 database_specific）", rec.Vulnerability.Severity)
	}
}

// TestParseOSV_SeverityFromVectorWhenDatabaseSpecificMissing database_specific 缺失时用向量串算出的等级。
func TestParseOSV_SeverityFromVectorWhenDatabaseSpecificMissing(t *testing.T) {
	raw := `{"id":"GHSA-vec","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Vulnerability.Severity != domain.SeverityMedium {
		t.Errorf("严重等级 = %q，期望 medium（由 CVSS 分数推出）", rec.Vulnerability.Severity)
	}
}

// TestParseOSV_WithdrawnMarksStatus withdrawn 非空 → 状态为 withdrawn。
func TestParseOSV_WithdrawnMarksStatus(t *testing.T) {
	raw := `{"id":"GHSA-wd","withdrawn":"2023-05-01T00:00:00Z"}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Status != domain.StatusWithdrawn {
		t.Errorf("状态 = %q，期望 withdrawn", rec.Status)
	}
	if rec.Vulnerability.Status != domain.StatusWithdrawn {
		t.Errorf("漏洞状态 = %q，期望 withdrawn", rec.Vulnerability.Status)
	}
}

// TestParseOSV_SeverityZeroIsUnknown 0 分映射为 unknown 而不是 low。
func TestParseOSV_SeverityZeroIsUnknown(t *testing.T) {
	raw := `{"id":"GHSA-zero","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"}]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Vulnerability.Severity != domain.SeverityUnknown {
		t.Errorf("0 分的严重等级 = %q，期望 unknown", rec.Vulnerability.Severity)
	}
}

// TestParseOSV_VendorEmptyStringNotNull vendor 缺失时是空串而非 NULL。
func TestParseOSV_VendorEmptyStringNotNull(t *testing.T) {
	body := zipOf(map[string]string{
		"x.json": advisoryJSON("GHSA-v", "", "npm", "pkg", "ECOSYSTEM", "1.0.0", ""),
	})
	srv := newZipServer(t, func(string) (int, []byte) { return http.StatusOK, body })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records[0].Affected) == 0 {
		t.Fatal("缺少受影响产品")
	}
	if batch.Records[0].Affected[0].Vendor != "" {
		t.Errorf("vendor = %q，期望空串", batch.Records[0].Affected[0].Vendor)
	}
}

// TestParseOSV_InvalidJSON 单条坏 JSON → 跳过该条（记 failed_ids）。
func TestParseOSV_InvalidJSON(t *testing.T) {
	body := zipOf(map[string]string{
		"good.json": advisoryJSON("GHSA-good", "", "npm", "pkg", "", "", ""),
		"bad.json":  "{not json",
	})
	srv := newZipServer(t, func(string) (int, []byte) { return http.StatusOK, body })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录（坏 JSON 被跳过），实际 %d", len(batch.Records))
	}
	if batch.Next.Extra["failed_ids"] == "" {
		t.Errorf("坏 JSON 应记入 failed_ids，实际 %#v", batch.Next.Extra)
	}
}
