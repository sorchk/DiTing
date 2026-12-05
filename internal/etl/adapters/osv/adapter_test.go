package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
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

// zipEntry 是 zipOfOrdered 的输入项。
type zipEntry struct {
	name    string
	content string
}

// zipOfOrdered 按给定顺序打包 JSON 条目（顺序可预期，用于多窗口续传测试）。
func zipOfOrdered(files []zipEntry) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range files {
		w, err := zw.Create(f.name)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write([]byte(f.content)); err != nil {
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

// advisoryWithUpstream 构造一条带 upstream 字段的 advisory（发行版 advisory 用）。
func advisoryWithUpstream(id, upstream, ecosystem, product, rangeType, introduced, fixed string) string {
	s := advisoryJSON(id, "", ecosystem, product, rangeType, introduced, fixed)
	return strings.Replace(s, `{"id":"`+id+`",`, `{"id":"`+id+`","upstream":["`+upstream+`"],`, 1)
}

// newZipServer 启动一个按生态返回 zip 的测试服务器。
//
// 路径第一段是**桶里的真实目录名**（PyPI / Go / Debian …），
// 与适配器的生态名映射保持一致。
//
// handler 返回的 etag 非空时写入响应头；请求带 If-None-Match 且与服务端
// etag 相同时返回 304。
func newZipServer(t *testing.T, handler func(eco string) (int, []byte, string)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		eco := ""
		if len(parts) > 0 {
			eco = parts[0]
		}
		code, body, etag := handler(eco)
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		if code == http.StatusNotModified {
			w.WriteHeader(code)
			return
		}
		if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm != "" && inm == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(code)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// fetchAll 反复调用 Fetch 直到没有后续窗口，返回全部记录与最终游标。
func fetchAll(t *testing.T, a *Adapter, cur etl.Cursor) ([]domain.SourceRecord, etl.Cursor) {
	t.Helper()
	var all []domain.SourceRecord
	for i := 0; i < 200; i++ {
		batch, err := a.Fetch(context.Background(), cur)
		if err != nil {
			t.Fatalf("抓取失败：%v", err)
		}
		all = append(all, batch.Records...)
		cur = batch.Next
		if !strings.EqualFold(strings.TrimSpace(cur.Extra[etl.ExtraKeyMore]), "true") {
			return all, cur
		}
	}
	t.Fatal("Fetch 未在 200 轮内结束")
	return nil, cur
}

// TestFetch_ReadsZipEntries 读取 zip 内的 advisory。
func TestFetch_ReadsZipEntries(t *testing.T) {
	body := zipOf(map[string]string{
		"GHSA-aaaa.json": advisoryJSON("GHSA-aaaa", "", "npm", "left-pad", "", "", ""),
		"GHSA-bbbb.json": advisoryJSON("GHSA-bbbb", "", "npm", "lodash", "", "", ""),
	})
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	records, _ := fetchAll(t, a, etl.Cursor{})
	if len(records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(records))
	}
	ids := map[string]bool{}
	for _, r := range records {
		ids[r.SourceID] = true
		if r.Source != "osv" {
			t.Errorf("来源标识 = %q，期望 osv", r.Source)
		}
	}
	if !ids["GHSA-aaaa"] || !ids["GHSA-bbbb"] {
		t.Fatalf("记录 ID 不对：%v", ids)
	}
}

// TestFetch_MultiWindowNoDuplication 多窗口续传：每个 entry 只出现一次。
//
// 这条用例守的是一个已经踩过的坑：窗口之间靠 entry 序号续传，如果跳过
// 逻辑写错（拿"已消费条数"当"已遍历条数"），每个窗口都会重读第一窗口的
// 那批 entry —— 抓取计数一路涨，落库却只有第一窗口的记录。
func TestFetch_MultiWindowNoDuplication(t *testing.T) {
	files := make([]zipEntry, 0, 7)
	wantIDs := make([]string, 0, 7)
	for i := 0; i < 7; i++ {
		id := fmt.Sprintf("GHSA-%04d", i)
		files = append(files, zipEntry{
			name:    id + ".json",
			content: advisoryJSON(id, "", "npm", "pkg", "", "", ""),
		})
		wantIDs = append(wantIDs, id)
	}
	body := zipOfOrdered(files)
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")
	a.windowSize = 2 // 窗口调小，逼出多窗口路径

	records, _ := fetchAll(t, a, etl.Cursor{})
	if len(records) != len(wantIDs) {
		t.Fatalf("期望 %d 条记录，实际 %d", len(wantIDs), len(records))
	}
	seen := map[string]int{}
	for _, r := range records {
		seen[r.SourceID]++
	}
	for _, id := range wantIDs {
		switch seen[id] {
		case 1:
		case 0:
			t.Errorf("记录 %s 缺失", id)
		default:
			t.Errorf("记录 %s 重复出现 %d 次", id, seen[id])
		}
	}
}

// TestFetch_MultiWindowResumesFromCursor 中断续传：带上 entry 序号的游标
// 应当从对应位置继续，而不是从头再读一遍。
func TestFetch_MultiWindowResumesFromCursor(t *testing.T) {
	files := make([]zipEntry, 0, 6)
	wantIDs := make([]string, 0, 6)
	for i := 0; i < 6; i++ {
		id := fmt.Sprintf("GHSA-%04d", i)
		files = append(files, zipEntry{
			name:    id + ".json",
			content: advisoryJSON(id, "", "npm", "pkg", "", "", ""),
		})
		wantIDs = append(wantIDs, id)
	}
	body := zipOfOrdered(files)
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")
	a.windowSize = 2

	// 从第 3 条（序号 3）继续。
	cur := etl.Cursor{Extra: map[string]string{
		extraEco:                "npm",
		extraEntry:              "3",
		extraETagPrefix + "npm": "\"etag-1\"",
	}}
	batch, err := a.Fetch(context.Background(), cur)
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(batch.Records))
	}
	if batch.Records[0].SourceID != wantIDs[3] {
		t.Errorf("首条 = %s，期望 %s", batch.Records[0].SourceID, wantIDs[3])
	}
	if batch.Records[1].SourceID != wantIDs[4] {
		t.Errorf("次条 = %s，期望 %s", batch.Records[1].SourceID, wantIDs[4])
	}
	// 续传窗口不应重置起点（包没变）。
	if got := batch.Next.Extra[extraEntry]; got != "5" {
		t.Errorf("游标 entry = %q，期望 5", got)
	}
}

// TestFetch_ParsesAliasesAndAffected 别名 → 规范 ID；ranges → 版本区间。
func TestFetch_ParsesAliasesAndAffected(t *testing.T) {
	body := zipOf(map[string]string{
		"GHSA-aaaa.json": advisoryJSON("GHSA-aaaa", "CVE-2024-0001", "npm", "left-pad", "", "", ""),
		"GHSA-cccc.json": advisoryJSON("GHSA-cccc", "", "Go", "example.org/x", "ECOSYSTEM", "1.0.0", "1.2.0"),
	})
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm", "Go"}, "test-ua")

	records, _ := fetchAll(t, a, etl.Cursor{})
	byID := map[string]domain.SourceRecord{}
	for _, r := range records {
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
	if p.Ecosystem != "go" {
		t.Errorf("ecosystem = %q，期望 go（基础生态名）", p.Ecosystem)
	}
}

// TestFetch_MultipleEcosystems 多个生态各取一次，且用的是桶里的真实目录名。
func TestFetch_MultipleEcosystems(t *testing.T) {
	seen := map[string]int{}
	srv := newZipServer(t, func(eco string) (int, []byte, string) {
		seen[eco]++
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-"+eco, "", eco, "pkg", "", "", ""),
		}), ""
	})
	a := New(srv.URL+"/", nil, []string{"npm", "go"}, "test-ua")

	records, _ := fetchAll(t, a, etl.Cursor{})
	if len(records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(records))
	}
	if seen["npm"] != 1 || seen["Go"] != 1 {
		t.Fatalf("请求次数或目录名不对：%v", seen)
	}
}

// TestFetch_FailedEcosystemIsReported 某生态 404 → 记录失败并继续其它生态。
//
// 关键回归点：失败必须写进 ExtraKeyErrors，否则管线会把这次同步
// 记成成功（"跳过的生态"被误当成"没有新数据"）。
func TestFetch_FailedEcosystemIsReported(t *testing.T) {
	srv := newZipServer(t, func(eco string) (int, []byte, string) {
		if eco == "missing" {
			return http.StatusNotFound, nil, ""
		}
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-ok", "", eco, "pkg", "", "", ""),
		}), ""
	})
	a := New(srv.URL+"/", nil, []string{"missing", "npm"}, "test-ua")

	records, cur := fetchAll(t, a, etl.Cursor{})
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录（另一生态被跳过），实际 %d", len(records))
	}
	if cur.Extra[etl.ExtraKeyErrors] == "" {
		t.Errorf("失败生态应记入 %s，实际 %#v", etl.ExtraKeyErrors, cur.Extra)
	}
	if cur.Extra[extraFailedEcos] == "" {
		t.Errorf("应记录失败的生态，实际 %#v", cur.Extra)
	}
}

// TestFetch_ETagNotModifiedSkipsEcosystem 命中 304 → 该生态跳过、不产出记录。
//
// 条件请求用的是 extraDoneETagPrefix（已完整入库的那份快照的 ETag）。
func TestFetch_ETagNotModifiedSkipsEcosystem(t *testing.T) {
	calls := 0
	srv := newZipServer(t, func(string) (int, []byte, string) {
		calls++
		return http.StatusNotModified, nil, `"abc"`
	})
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	records, cur := fetchAll(t, a, etl.Cursor{Extra: map[string]string{extraDoneETagPrefix + "npm": `"abc"`}})
	if len(records) != 0 {
		t.Fatalf("期望 0 条记录，实际 %d", len(records))
	}
	if calls != 1 {
		t.Fatalf("期望请求 1 次，实际 %d 次", calls)
	}
	if cur.Extra[extraDoneETagPrefix+"npm"] != `"abc"` {
		t.Errorf("304 时应保留 done ETag，实际 %q", cur.Extra[extraDoneETagPrefix+"npm"])
	}
	if cur.Extra[etl.ExtraKeyErrors] != "" {
		t.Errorf("304 不算失败，实际 %#v", cur.Extra)
	}
}

// TestFetch_DoneETagWrittenOnlyAfterFullIngest done ETag 只在生态跑完后写。
//
// 这条用例守的是一个会静默丢数据的坑：done ETag 是下一轮做条件请求
// （If-None-Match）的唯一依据。如果半途就写，同一份包在下一轮会被
// 304 短路 → 该生态被永久跳过 → 剩下的数据再也补不齐，且没有报错。
func TestFetch_DoneETagWrittenOnlyAfterFullIngest(t *testing.T) {
	files := make([]zipEntry, 0, 5)
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("GHSA-%04d", i)
		files = append(files, zipEntry{
			name:    id + ".json",
			content: advisoryJSON(id, "", "npm", "pkg", "", "", ""),
		})
	}
	body := zipOfOrdered(files)
	srv := newZipServer(t, func(string) (int, []byte, string) {
		return http.StatusOK, body, `"etag-1"`
	})
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")
	a.windowSize = 2

	// 第一窗：还有剩余 entry，生态没跑完 → 不应写 done ETag。
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d", len(batch.Records))
	}
	if batch.Next.Extra[extraDoneETagPrefix+"npm"] != "" {
		t.Errorf("生态未跑完不应写 done ETag，实际 %q",
			batch.Next.Extra[extraDoneETagPrefix+"npm"])
	}
	if batch.Next.Extra[extraETagPrefix+"npm"] != `"etag-1"` {
		t.Errorf("应记录正在处理的 ETag，实际 %q",
			batch.Next.Extra[extraETagPrefix+"npm"])
	}

	// 跑完剩下的窗口 → 此时才写 done ETag。
	_, cur := fetchAll(t, a, batch.Next)
	if cur.Extra[extraDoneETagPrefix+"npm"] != `"etag-1"` {
		t.Errorf("生态跑完后应写 done ETag，实际 %q",
			cur.Extra[extraDoneETagPrefix+"npm"])
	}
}

// TestFetch_InterruptedEcosystemIsNotSkippedNextRound 中断过的生态下一轮
// 不能被 304 永久跳过。
//
// 复现的坑：某生态在一轮里没跑完就被中断（进程被杀 / 窗口解析失败后
// advance 到下一个生态），游标里只留下 extraETagPrefix（半截进度），
// 没有 extraDoneETagPrefix。若拿半截进度做条件请求，包没变时服务端回
// 304 → 该生态被永久跳过 → 剩下的数据再也补不齐。
//
// 这里模拟「半截进度的游标 + 新一轮」，服务端只在收到 If-None-Match
// 时回 304；正确实现应该完全不做条件请求，把 npm 重新完整抓一遍。
func TestFetch_InterruptedEcosystemIsNotSkippedNextRound(t *testing.T) {
	files := make([]zipEntry, 0, 3)
	for i := 0; i < 3; i++ {
		id := fmt.Sprintf("GHSA-%04d", i)
		files = append(files, zipEntry{
			name:    id + ".json",
			content: advisoryJSON(id, "", "npm", "pkg", "", "", ""),
		})
	}
	body := zipOfOrdered(files)

	// 服务端只在收到 If-None-Match 时回 304，并记录每次请求的条件头。
	var gotIfNoneMatch []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inm := strings.TrimSpace(r.Header.Get("If-None-Match"))
		gotIfNoneMatch = append(gotIfNoneMatch, inm)
		w.Header().Set("ETag", `"etag-1"`)
		if inm != "" && inm == `"etag-1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	// 游标：半截进度（extraETagPrefix 有值），没有 done ETag。
	records, _ := fetchAll(t, a, etl.Cursor{Extra: map[string]string{
		extraETagPrefix + "npm": `"etag-1"`,
	}})
	if len(records) != 3 {
		t.Fatalf("期望重新抓到 3 条记录，实际 %d", len(records))
	}
	for _, inm := range gotIfNoneMatch {
		if inm == `"etag-1"` {
			t.Fatalf("半截进度的生态不该被条件请求短路：If-None-Match = %q", inm)
		}
	}
}

// TestFetch_EtagPerEcosystem 各生态各自记 ETag。
func TestFetch_EtagPerEcosystem(t *testing.T) {
	srv := newZipServer(t, func(eco string) (int, []byte, string) {
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-"+eco, "", eco, "pkg", "", "", ""),
		}), `"etag-` + eco + `"`
	})
	a := New(srv.URL+"/", nil, []string{"npm", "pypi"}, "test-ua")

	_, cur := fetchAll(t, a, etl.Cursor{})
	if cur.Extra[extraETagPrefix+"npm"] != `"etag-npm"` {
		t.Errorf("npm 的 ETag = %q", cur.Extra[extraETagPrefix+"npm"])
	}
	if cur.Extra[extraETagPrefix+"pypi"] != `"etag-PyPI"` {
		t.Errorf("pypi 的 ETag = %q", cur.Extra[extraETagPrefix+"pypi"])
	}
	// 跑完的生态要同时留下 done ETag（下一轮条件请求的唯一依据）。
	if cur.Extra[extraDoneETagPrefix+"npm"] != `"etag-npm"` {
		t.Errorf("npm 的 done ETag = %q", cur.Extra[extraDoneETagPrefix+"npm"])
	}
	if cur.Extra[extraDoneETagPrefix+"pypi"] != `"etag-PyPI"` {
		t.Errorf("pypi 的 done ETag = %q", cur.Extra[extraDoneETagPrefix+"pypi"])
	}
}

// TestFetch_CycleResetClearsErrors 一轮结束后再开新一轮 → 上一轮的错误被清掉。
//
// 否则"上一轮失败、本轮成功"仍会被判成失败。
func TestFetch_CycleResetClearsErrors(t *testing.T) {
	srv := newZipServer(t, func(eco string) (int, []byte, string) {
		if eco == "missing" {
			return http.StatusNotFound, nil, ""
		}
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-ok", "", eco, "pkg", "", "", ""),
		}), ""
	})
	a := New(srv.URL+"/", nil, []string{"missing", "npm"}, "test-ua")

	_, cur := fetchAll(t, a, etl.Cursor{})
	if cur.Extra[etl.ExtraKeyErrors] == "" {
		t.Fatalf("第一轮应记录失败，实际 %#v", cur.Extra)
	}
	if cur.Extra[extraCycleDone] != "true" {
		t.Fatalf("一轮结束后应标记 cycle_done，实际 %#v", cur.Extra)
	}

	// 第二轮：missing 这次正常返回 → 不再有错误。
	srv2 := newZipServer(t, func(string) (int, []byte, string) {
		return http.StatusOK, zipOf(map[string]string{
			"x.json": advisoryJSON("GHSA-ok", "", "npm", "pkg", "", "", ""),
		}), ""
	})
	a2 := New(srv2.URL+"/", nil, []string{"missing", "npm"}, "test-ua")
	_, cur2 := fetchAll(t, a2, cur)
	if cur2.Extra[etl.ExtraKeyErrors] != "" {
		t.Errorf("新一轮应清掉上一轮的错误，实际 %#v", cur2.Extra)
	}
}

// TestFetch_PrimaryIDPrefersCVEAlias 有 CVE 别名时用别名；没有则用自身 id。
func TestFetch_PrimaryIDPrefersCVEAlias(t *testing.T) {
	body := zipOf(map[string]string{
		"a.json": advisoryJSON("GHSA-with-cve", "CVE-2024-1111", "npm", "pkg", "", "", ""),
		"b.json": advisoryJSON("GHSA-no-cve", "", "npm", "pkg", "", "", ""),
	})
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	records, _ := fetchAll(t, a, etl.Cursor{})
	got := map[string]string{}
	for _, r := range records {
		got[r.SourceID] = r.Vulnerability.PrimaryID
	}
	if got["GHSA-with-cve"] != "CVE-2024-1111" {
		t.Errorf("有 CVE 别名时规范 ID = %q，期望 CVE-2024-1111", got["GHSA-with-cve"])
	}
	if got["GHSA-no-cve"] != "GHSA-no-cve" {
		t.Errorf("无 CVE 别名时应回落自身 id，实际 %q", got["GHSA-no-cve"])
	}
}

// TestParseOSV_UpstreamProvidesCVEId 发行版 advisory 用 upstream 里的 CVE 当规范 ID。
//
// Alpine 的 ALPINE-CVE-2006-20001 自身 id 不是 CVE，upstream 才是。
func TestParseOSV_UpstreamProvidesCVEId(t *testing.T) {
	raw := advisoryWithUpstream("ALPINE-CVE-2006-20001", "CVE-2006-20001",
		"Alpine:v3.14", "openssl", "ECOSYSTEM", "0", "2.4.55-r0")
	rec, err := parseAdvisory("alpine", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if rec.Vulnerability.PrimaryID != "CVE-2006-20001" {
		t.Errorf("规范 ID = %q，期望 CVE-2006-20001", rec.Vulnerability.PrimaryID)
	}
	if rec.SourceID != "ALPINE-CVE-2006-20001" {
		t.Errorf("源内 ID = %q，期望保留发行版编号", rec.SourceID)
	}
	if len(rec.Affected) != 1 {
		t.Fatalf("期望 1 条受影响产品，实际 %d", len(rec.Affected))
	}
	if rec.Affected[0].Ecosystem != "alpine" {
		t.Errorf("ecosystem = %q，期望 alpine（去掉发行版后缀）", rec.Affected[0].Ecosystem)
	}
	if rec.Affected[0].VersionEnd != "2.4.55-r0" {
		t.Errorf("修复版本 = %q", rec.Affected[0].VersionEnd)
	}
}

// TestParseOSV_MultiEcosystemInOneAdvisory 一条 advisory 可跨生态 → 每个产品行各自带生态。
func TestParseOSV_MultiEcosystemInOneAdvisory(t *testing.T) {
	raw := `{"id":"GHSA-multi","affected":[` +
		`{"package":{"name":"aws-cdk-lib","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":"2.253.0"}]}]},` +
		`{"package":{"name":"aws-cdk-lib","ecosystem":"PyPI"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0","fixed":"2.253.0"}]}]}` +
		`]}`
	rec, err := parseAdvisory("npm", []byte(raw))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(rec.Affected) != 2 {
		t.Fatalf("期望 2 条受影响产品，实际 %d", len(rec.Affected))
	}
	if rec.Affected[0].Ecosystem != "npm" || rec.Affected[1].Ecosystem != "pypi" {
		t.Errorf("生态未按包区分：%q / %q",
			rec.Affected[0].Ecosystem, rec.Affected[1].Ecosystem)
	}
}

// TestBaseEcosystem 发行版后缀被去掉、语言生态被小写化。
func TestBaseEcosystem(t *testing.T) {
	cases := map[string]string{
		"Alpine:v3.14": "alpine",
		"Debian:13":    "debian",
		"Ubuntu:22.04": "ubuntu",
		"PyPI":         "pypi",
		"npm":          "npm",
		"Go":           "go",
		"Maven":        "maven",
		"NuGet":        "nuget",
		"crates.io":    "crates.io",
		"":             "",
	}
	for in, want := range cases {
		if got := BaseEcosystem(in); got != want {
			t.Errorf("BaseEcosystem(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestNormalizeEcosystemList 配置侧大小写不敏感、去重、去空。
func TestNormalizeEcosystemList(t *testing.T) {
	got := NormalizeEcosystemList([]string{"PyPI", "pypi", " Debian ", "", "Alpine:v3.14"})
	want := []string{"pypi", "debian", "alpine"}
	if len(got) != len(want) {
		t.Fatalf("归一结果 = %v，期望 %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("归一结果 = %v，期望 %v", got, want)
		}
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
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	records, _ := fetchAll(t, a, etl.Cursor{})
	if len(records) == 0 || len(records[0].Affected) == 0 {
		t.Fatal("缺少受影响产品")
	}
	if records[0].Affected[0].Vendor != "" {
		t.Errorf("vendor = %q，期望空串", records[0].Affected[0].Vendor)
	}
}

// TestParseOSV_InvalidJSON 单条坏 JSON → 跳过该条（记 failed_ids）。
func TestParseOSV_InvalidJSON(t *testing.T) {
	body := zipOf(map[string]string{
		"good.json": advisoryJSON("GHSA-good", "", "npm", "pkg", "", "", ""),
		"bad.json":  "{not json",
	})
	srv := newZipServer(t, func(string) (int, []byte, string) { return http.StatusOK, body, "" })
	a := New(srv.URL+"/", nil, []string{"npm"}, "test-ua")

	records, cur := fetchAll(t, a, etl.Cursor{})
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录（坏 JSON 被跳过），实际 %d", len(records))
	}
	if cur.Extra[extraFailedIDs] == "" {
		t.Errorf("坏 JSON 应记入 %s，实际 %#v", extraFailedIDs, cur.Extra)
	}
}
