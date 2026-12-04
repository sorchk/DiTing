package nvd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/diting/diting/internal/etl"
)

// fakeNVD 是 NVD API 2.0 的可编程模拟器：记录全部请求，并按测试给定的逻辑应答。
type fakeNVD struct {
	mu       sync.Mutex
	requests []url.Values
	headers  []http.Header
	respond  func(idx int, q url.Values) (int, map[string]string, string)
}

func (f *fakeNVD) handle(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f.mu.Lock()
	f.requests = append(f.requests, q)
	f.headers = append(f.headers, r.Header.Clone())
	idx := len(f.requests) - 1
	f.mu.Unlock()

	status, headers, body := http.StatusOK, map[string]string(nil), nvdPage(0)
	if f.respond != nil {
		status, headers, body = f.respond(idx, q)
	}
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeNVD) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *fakeNVD) request(i int) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[i]
}

func (f *fakeNVD) lastRequest() url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

func (f *fakeNVD) header(i int) http.Header {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.headers[i]
}

// nvdParamGuard 模拟上游的参数校验：
// 缺少 lastModStartDate / lastModEndDate 时上游返回
// 404 + 空 body + 响应头 message: Invalid parameter: …
func nvdParamGuard(q url.Values) (int, map[string]string, string, bool) {
	if q.Get("lastModStartDate") == "" || q.Get("lastModEndDate") == "" {
		return http.StatusNotFound,
			map[string]string{"message": "Invalid parameter: lastModifiedEndDate"},
			"", true
	}
	return 0, nil, "", false
}

// newTestServer 启动模拟上游的 httptest 服务器。
//
// respond 为 nil 时返回空页；无论是否自定义应答，都会先过一遍上游的参数校验，
// 因此"参数名写错 → 404"这条真实行为在所有用例里都被模拟。
func newTestServer(t *testing.T,
	respond func(idx int, q url.Values) (int, map[string]string, string)) (*fakeNVD, string) {
	t.Helper()
	f := &fakeNVD{}
	f.respond = func(idx int, q url.Values) (int, map[string]string, string) {
		if status, headers, body, bad := nvdParamGuard(q); bad {
			return status, headers, body
		}
		if respond != nil {
			return respond(idx, q)
		}
		return http.StatusOK, nil, nvdPage(0)
	}
	srv := httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

// newTestAdapter 构造测试用适配器：放宽限速，避免用例被官方限速拖慢。
//
// 一次 Fetch 只返回一个窗口（控制器裁定 2026-12-04），窗口推进由管线负责，
// 因此这里不需要任何窗口数上限。
func newTestAdapter(baseURL string) *Adapter {
	a := New(baseURL, &http.Client{Timeout: 10 * time.Second}, "", "DiTing-ETL/test")
	a.RateLimit = 100000
	a.RateWindow = time.Millisecond
	return a
}

// nvdPage 拼出一页 NVD 响应。
func nvdPage(total int, vulns ...string) string {
	return fmt.Sprintf(
		`{"resultsPerPage":2000,"startIndex":0,"totalResults":%d,"format":"NVD_CVE","version":"2.0",`+
			`"timestamp":"2026-12-04T00:00:00.000","vulnerabilities":[%s]}`,
		total, strings.Join(vulns, ","))
}

// vulnCVE 构造一条最小可用的漏洞记录。
func vulnCVE(id string) string {
	return fmt.Sprintf(
		`{"cve":{"id":%q,"sourceIdentifier":"cve@mitre.org",`+
			`"published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000",`+
			`"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"desc of %s"}]}}`,
		id, id)
}

// TestFetch_Paginates 分页：把 totalResults=3 的结果按 2+1 两页取回。
func TestFetch_Paginates(t *testing.T) {
	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		switch q.Get("startIndex") {
		case "0":
			return http.StatusOK, nil, nvdPage(3, vulnCVE("CVE-2024-0001"), vulnCVE("CVE-2024-0002"))
		case "2":
			return http.StatusOK, nil, nvdPage(3, vulnCVE("CVE-2024-0003"))
		}
		return http.StatusOK, nil, nvdPage(3)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 3 {
		t.Fatalf("期望 3 条记录，实际 %d 条", len(batch.Records))
	}
	if f.count() != 2 {
		t.Fatalf("期望 2 次请求（两页），实际 %d 次", f.count())
	}
	if got := f.request(1).Get("startIndex"); got != "2" {
		t.Fatalf("期望第二页 startIndex=2，实际 %q", got)
	}
	if got := f.request(0).Get("resultsPerPage"); got != "2000" {
		t.Fatalf("期望 resultsPerPage=2000，实际 %q", got)
	}
}

// TestFetch_UsesAPIKeyAndUserAgent 请求头：带 API Key 时发 apiKey 头；不带时该头缺席。
func TestFetch_UsesAPIKeyAndUserAgent(t *testing.T) {
	f, base := newTestServer(t, nil)

	withKey := New(base, &http.Client{Timeout: 5 * time.Second}, "secret-key", "DiTing-ETL/1.0 (test)")
	withKey.RateLimit = 100000
	if _, err := withKey.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	h := f.header(0)
	if got := h.Get("apiKey"); got != "secret-key" {
		t.Fatalf("期望 apiKey 头为 secret-key，实际 %q", got)
	}
	if got := h.Get("User-Agent"); got != "DiTing-ETL/1.0 (test)" {
		t.Fatalf("期望 User-Agent 为 DiTing-ETL/1.0 (test)，实际 %q", got)
	}

	noKey := newTestAdapter(base)
	if _, err := noKey.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if got := f.header(1).Get("apiKey"); got != "" {
		t.Fatalf("无 API Key 时不应发送 apiKey 头，实际 %q", got)
	}
	if len(f.header(1).Values("apiKey")) != 0 {
		t.Fatalf("无 API Key 时不应出现 apiKey 头")
	}
}

// TestFetch_ParsesCVSSAndCPE 解析：CVSS v3.1 分数/向量/等级与 CPE 受影响产品。
func TestFetch_ParsesCVSSAndCPE(t *testing.T) {
	const criteria = "cpe:2.3:a:eric_allman:sendmail:5.58:*:*:*:*:*:*:*"
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, fmt.Sprintf(`{"cve":{
			"id":"CVE-2024-3094",
			"published":"2024-04-01T00:00:00.000",
			"lastModified":"2024-04-02T00:00:00.000",
			"vulnStatus":"Analyzed",
			"descriptions":[{"lang":"en","value":"A critical flaw."}],
			"metrics":{"cvssMetricV31":[{"source":"nvd@nist.gov","type":"Primary",
				"cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
			"configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
				{"vulnerable":true,"criteria":%q,"matchCriteriaId":"1D07F493-1D0F-4C4F-9F4E-9C1E0C1B7C7E",
				 "versionStartIncluding":"1.0","versionEndExcluding":"2.0"}]}]}]
		}}`, criteria))
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	rec := batch.Records[0]

	if rec.Source != SourceName {
		t.Fatalf("期望来源 %q，实际 %q", SourceName, rec.Source)
	}
	if rec.SourceID != "CVE-2024-3094" {
		t.Fatalf("期望 SourceID=CVE-2024-3094，实际 %q", rec.SourceID)
	}
	if rec.Vulnerability.PrimaryID != "CVE-2024-3094" {
		t.Fatalf("期望 PrimaryID=CVE-2024-3094，实际 %q", rec.Vulnerability.PrimaryID)
	}
	if rec.Vulnerability.CVSSv3Score == nil || *rec.Vulnerability.CVSSv3Score != 9.8 {
		t.Fatalf("期望 CVSSv3Score=9.8，实际 %v", rec.Vulnerability.CVSSv3Score)
	}
	if got := rec.Vulnerability.CVSSv3Vector; got != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("CVSS 向量解析错误：%q", got)
	}
	if rec.Vulnerability.Severity != "critical" {
		t.Fatalf("期望 severity=critical，实际 %q", rec.Vulnerability.Severity)
	}

	if len(rec.Affected) != 1 {
		t.Fatalf("期望 1 条受影响产品，实际 %d 条：%+v", len(rec.Affected), rec.Affected)
	}
	ap := rec.Affected[0]
	if ap.Vendor != "eric_allman" {
		t.Fatalf("期望 vendor=eric_allman，实际 %q", ap.Vendor)
	}
	if ap.Product != "sendmail" {
		t.Fatalf("期望 product=sendmail，实际 %q", ap.Product)
	}
	if ap.CPE != criteria {
		t.Fatalf("期望 cpe=%q，实际 %q", criteria, ap.CPE)
	}
	if ap.RangeKind != "cpe" {
		t.Fatalf("期望 range_kind=cpe，实际 %q", ap.RangeKind)
	}
	if ap.VersionStart != "1.0" || ap.VersionEnd != "2.0" {
		t.Fatalf("期望版本区间 [1.0,2.0)，实际 [%q,%q]", ap.VersionStart, ap.VersionEnd)
	}
	if ap.VersionStartExclusive || ap.VersionEndInclusive {
		t.Fatalf("期望起点含、终点不含，实际 startExclusive=%v endInclusive=%v",
			ap.VersionStartExclusive, ap.VersionEndInclusive)
	}
	if ap.VersionRangeRaw == "" {
		t.Fatalf("version_range_raw 不得为空")
	}
}

// TestFetch_UsesCursorWindow 游标水位线：LastModified 非零时作为 lastModStartDate 的下界。
func TestFetch_UsesCursorWindow(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	cur := etl.Cursor{LastModified: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)}
	if _, err := a.Fetch(context.Background(), cur); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	q := f.request(0)
	if got := q.Get("lastModStartDate"); got != "2026-11-01T00:00:00.000" {
		t.Fatalf("期望 lastModStartDate=2026-11-01T00:00:00.000，实际 %q", got)
	}
	if q.Get("lastModEndDate") == "" {
		t.Fatalf("期望带上 lastModEndDate，实际请求 %q", q.Encode())
	}
	start, err1 := time.Parse(dateLayout, q.Get("lastModStartDate"))
	end, err2 := time.Parse(dateLayout, q.Get("lastModEndDate"))
	if err1 != nil || err2 != nil {
		t.Fatalf("时间参数格式错误：%v / %v", err1, err2)
	}
	if end.Sub(start) > 120*24*time.Hour {
		t.Fatalf("期望窗口跨度 ≤ 120 天，实际 %v", end.Sub(start))
	}
}

// TestFetch_UnknownDateParamsReturnError 上游参数错误（404 + message: Invalid parameter）必须报错。
func TestFetch_UnknownDateParamsReturnError(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusNotFound,
			map[string]string{"message": "Invalid parameter: lastModifiedEndDate"},
			""
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err == nil {
		t.Fatalf("期望报错（参数错误不得静默当成无数据），实际无错")
	}
	if !strings.Contains(err.Error(), "Invalid parameter") {
		t.Fatalf("期望错误信息含 Invalid parameter，实际 %v", err)
	}
	// 必须是"参数错误"这一类错误，而不是普通的 HTTP 失败。
	var pe *paramError
	if !errors.As(err, &pe) {
		t.Fatalf("期望 *paramError（参数错误），实际 %T：%v", err, err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("参数错误时不得返回记录，实际 %d 条", len(batch.Records))
	}
}

// TestFetch_UsesCorrectDateParamNames 增量参数名必须是 lastModStartDate / lastModEndDate。
func TestFetch_UsesCorrectDateParamNames(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	q := f.request(0)
	if q.Get("lastModStartDate") == "" || q.Get("lastModEndDate") == "" {
		t.Fatalf("期望带上 lastModStartDate / lastModEndDate，实际请求 %q", q.Encode())
	}
	for _, wrong := range []string{"lastModifiedStartDate", "lastModifiedEndDate"} {
		if _, ok := q[wrong]; ok {
			t.Fatalf("不得使用错误参数名 %q，实际请求 %q", wrong, q.Encode())
		}
	}
}

// TestFetch_SkipsNAPlaceholderAffected affected[] 的 "n/a" 占位必须跳过。
func TestFetch_SkipsNAPlaceholderAffected(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1,
			`{"cve":{"id":"CVE-2024-0001","affected":[{"source":"cve@mitre.org","affectedData":[
				{"vendor":"n/a","product":"n/a","versions":[{"version":"n/a","status":"affected"}]}]}]}}`,
			`{"cve":{"id":"CVE-2024-0002","affected":[{"source":"cve@mitre.org","affectedData":[
				{"vendor":"n/a","product":"sendmail","versions":[{"version":"5.58","status":"affected"}]}]}]}}`,
		)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d 条", len(batch.Records))
	}
	for _, rec := range batch.Records {
		if len(rec.Affected) != 0 {
			t.Fatalf("%s 的 n/a 占位不应产出受影响产品，实际 %+v", rec.SourceID, rec.Affected)
		}
	}
}

// TestFetch_SkipsNonePlaceholderAffected affected[] 的 "none" 等占位同样必须跳过。
func TestFetch_SkipsNonePlaceholderAffected(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1,
			`{"cve":{"id":"CVE-2024-0001","affected":[{"source":"cve@mitre.org","affectedData":[
				{"vendor":"none","product":"none","versions":[{"version":"none","status":"affected"}]}]}]}}`,
			`{"cve":{"id":"CVE-2024-0002","affected":[{"source":"cve@mitre.org","affectedData":[
				{"vendor":"acme","product":"widget","versions":[{"version":"none","status":"affected"}]}]}]}}`,
		)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	for _, rec := range batch.Records {
		if len(rec.Affected) != 0 {
			t.Fatalf("%s 的占位版本不应产出受影响产品，实际 %+v", rec.SourceID, rec.Affected)
		}
	}
}

// TestFetch_CWEOnlyAcceptsNumeric CWE 只接受 CWE-\d+。
func TestFetch_CWEOnlyAcceptsNumeric(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, `{"cve":{"id":"CVE-2024-0001",
			"weaknesses":[{"source":"nvd@nist.gov","type":"Primary","description":[
				{"lang":"en","value":"NVD-CWE-Other"},
				{"lang":"en","value":"NVD-CWE-noinfo"},
				{"lang":"en","value":"CWE-79"}]}]}}`)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	cwes := batch.Records[0].Vulnerability.CWEIDs
	if len(cwes) != 1 || cwes[0] != "CWE-79" {
		t.Fatalf("期望 CWE 列表仅含 CWE-79，实际 %#v", cwes)
	}
}

// TestFetch_ReadsV2BaseSeverityFromMetricLevel 只有 cvssMetricV2 时，
// baseSeverity 在 metric 层，仍要能取到等级。
//
// 夹具里的分数（5.0 → 按分数折算应为 medium）与等级（HIGH）故意取不一致，
// 以便证明等级确实取自 metric 层的 baseSeverity 字段，而不是由分数折算。
func TestFetch_ReadsV2BaseSeverityFromMetricLevel(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, `{"cve":{"id":"CVE-2024-0002",
			"metrics":{"cvssMetricV2":[{"source":"nvd@nist.gov","type":"Primary",
				"baseSeverity":"HIGH",
				"cvssData":{"version":"2.0","vectorString":"AV:N/AC:L/Au:N/C:P/I:P/A:P","baseScore":5.0}}]}}}`)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	if got := batch.Records[0].Vulnerability.Severity; got != "high" {
		t.Fatalf("期望 severity=high（V2 的 baseSeverity 在 metric 层），实际 %q", got)
	}
	if batch.Records[0].Vulnerability.CVSSv3Score != nil {
		t.Fatalf("V2 分数不得写进 CVSSv3Score，实际 %v", *batch.Records[0].Vulnerability.CVSSv3Score)
	}
}

// TestFetch_WindowsAreAtMost120Days 时间窗：单窗 ≤ 120 天，全量从最早年份起逐窗推进。
func TestFetch_WindowsAreAtMost120Days(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	first := f.request(0)
	start, err1 := time.Parse(dateLayout, first.Get("lastModStartDate"))
	end, err2 := time.Parse(dateLayout, first.Get("lastModEndDate"))
	if err1 != nil || err2 != nil {
		t.Fatalf("时间参数格式错误：%v / %v", err1, err2)
	}
	if start.Format(dateLayout) != earliestDate {
		t.Fatalf("期望全量起点 %s，实际 %s", earliestDate, start.Format(dateLayout))
	}
	if end.Sub(start) > 120*24*time.Hour {
		t.Fatalf("期望首窗跨度 ≤ 120 天，实际 %v", end.Sub(start))
	}
	if !end.Before(time.Now()) {
		t.Fatalf("单窗不得覆盖全库时间跨度，结束时间 %s 不应晚于当前时间", end)
	}
	if batch.Next.Extra[extraNextStart] == "" {
		t.Fatalf("期望游标带 next_start 以便逐窗推进，实际 %#v", batch.Next.Extra)
	}

	// 第二轮：游标驱动，窗口继续向前推进。
	batch2, err := a.Fetch(context.Background(), batch.Next)
	if err != nil {
		t.Fatalf("第二轮抓取失败：%v", err)
	}
	second := f.lastRequest()
	start2, err3 := time.Parse(dateLayout, second.Get("lastModStartDate"))
	end2, err4 := time.Parse(dateLayout, second.Get("lastModEndDate"))
	if err3 != nil || err4 != nil {
		t.Fatalf("时间参数格式错误：%v / %v", err3, err4)
	}
	if !start2.After(start) {
		t.Fatalf("期望第二窗起点晚于第一窗（%s），实际 %s", start, start2)
	}
	if end2.Sub(start2) > 120*24*time.Hour {
		t.Fatalf("期望每窗跨度 ≤ 120 天，实际 %v", end2.Sub(start2))
	}
	if batch2.Next.Extra[extraNextStart] == "" {
		t.Fatalf("期望游标继续带 next_start，实际 %#v", batch2.Next.Extra)
	}
}

// TestFetch_ReturnsSingleWindowPerCall 一次 Fetch 只返回一个窗口：
// 两次调用各只发一组请求，且第二次的起点等于第一次返回的 next_start。
func TestFetch_ReturnsSingleWindowPerCall(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一次抓取失败：%v", err)
	}
	if first.Next.Extra[extraNextStart] == "" {
		t.Fatalf("期望第一个窗口返回 next_start，实际 %#v", first.Next.Extra)
	}
	requestsAfterFirst := f.count()

	cur := first.Next
	cur.LastModified = time.Time{} // 让起点由 next_start 决定
	second, err := a.Fetch(context.Background(), cur)
	if err != nil {
		t.Fatalf("第二次抓取失败：%v", err)
	}
	if f.count() <= requestsAfterFirst {
		t.Fatalf("期望第二次抓取发出新请求，实际请求总数 %d", f.count())
	}

	// 第二次请求的起点必须等于第一次返回的 next_start。
	q := f.request(requestsAfterFirst)
	gotStart, err := time.Parse(dateLayout, q.Get("lastModStartDate"))
	if err != nil {
		t.Fatalf("第二窗起点格式错误：%v", err)
	}
	wantStart, err := time.Parse(dateLayout, first.Next.Extra[extraNextStart])
	if err != nil {
		t.Fatalf("next_start 格式错误：%v", err)
	}
	if !gotStart.Equal(wantStart) {
		t.Fatalf("第二窗起点 %s 与上一窗返回的 next_start %s 不一致", gotStart, wantStart)
	}
	if second.Next.Extra[extraNextStart] == "" {
		t.Fatalf("期望第二窗也返回 next_start，实际 %#v", second.Next.Extra)
	}
}

// TestFetch_SetsMoreAndNextStart 还有后续窗口时：more=true 且 next_start = 本窗终点。
func TestFetch_SetsMoreAndNextStart(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if batch.Next.Extra[extraMore] != "true" {
		t.Fatalf("期望 more=true，实际 %#v", batch.Next.Extra)
	}
	q := f.request(0)
	end, err := time.Parse(dateLayout, q.Get("lastModEndDate"))
	if err != nil {
		t.Fatalf("窗口终点格式错误：%v", err)
	}
	if got := batch.Next.Extra[extraNextStart]; got != end.Format(dateLayout) {
		t.Fatalf("期望 next_start=%s（等于本窗终点），实际 %q", end.Format(dateLayout), got)
	}
}

// TestFetch_MoreFalseAtLatest 窗口已覆盖到当前时间时：more 为假。
func TestFetch_MoreFalseAtLatest(t *testing.T) {
	_, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	// 游标起点落在当前时间附近：窗口直接覆盖到 now，没有后续窗口。
	batch, err := a.Fetch(context.Background(), etl.Cursor{LastModified: time.Now().UTC().Add(-time.Hour)})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if batch.Next.Extra[extraMore] != "" {
		t.Fatalf("覆盖到当前时间后 more 应为空，实际 %q", batch.Next.Extra[extraMore])
	}
	if batch.Next.Extra[extraNextStart] != "" {
		t.Fatalf("覆盖到当前时间后 next_start 应为空，实际 %q", batch.Next.Extra[extraNextStart])
	}
}

// TestFetch_ResumesFromCursorNextStart 按游标里的 next_start 续取。
func TestFetch_ResumesFromCursorNextStart(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	const resume = "2024-03-01T00:00:00.000"
	if _, err := a.Fetch(context.Background(), etl.Cursor{Extra: map[string]string{extraNextStart: resume}}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	q := f.request(0)
	gotStart, err := time.Parse(dateLayout, q.Get("lastModStartDate"))
	if err != nil {
		t.Fatalf("起点格式错误：%v", err)
	}
	want, err := time.Parse(dateLayout, resume)
	if err != nil {
		t.Fatalf("续取起点格式错误：%v", err)
	}
	if !gotStart.Equal(want) {
		t.Fatalf("期望从游标 next_start %s 续取，实际 %s", want, gotStart)
	}
}

// TestFetch_WindowEdgesDoNotGap 相邻两窗共享端点时间：同一条记录不会被漏掉。
func TestFetch_WindowEdgesDoNotGap(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := newTestAdapter(base)

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一次抓取失败：%v", err)
	}
	cur := first.Next
	cur.LastModified = time.Time{}
	if _, err := a.Fetch(context.Background(), cur); err != nil {
		t.Fatalf("第二次抓取失败：%v", err)
	}

	q0 := f.request(0)
	end0, err := time.Parse(dateLayout, q0.Get("lastModEndDate"))
	if err != nil {
		t.Fatalf("第一窗终点格式错误：%v", err)
	}
	q1 := f.request(1)
	start1, err := time.Parse(dateLayout, q1.Get("lastModStartDate"))
	if err != nil {
		t.Fatalf("第二窗起点格式错误：%v", err)
	}
	if !start1.Equal(end0) {
		t.Fatalf("第二窗起点 %s 与第一窗终点 %s 之间存在时间缝隙", start1, end0)
	}
}

// TestFetch_RateLimited 限速与退避：429 按 Retry-After 退避后重试成功。
func TestFetch_RateLimited(t *testing.T) {
	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		if idx == 0 {
			return http.StatusTooManyRequests, map[string]string{"Retry-After": "1"}, ""
		}
		return http.StatusOK, nil, nvdPage(1, vulnCVE("CVE-2024-0001"))
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if f.count() != 2 {
		t.Fatalf("期望 2 次请求（1 次 429 + 1 次退避重试），实际 %d 次", f.count())
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
}

// TestFetch_EnforcesRequestRateLimit 无 API Key 时的官方限速（5 次/30 秒）必须生效。
func TestFetch_EnforcesRequestRateLimit(t *testing.T) {
	f, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		start := q.Get("startIndex")
		switch start {
		case "0":
			return http.StatusOK, nil, nvdPage(3, vulnCVE("CVE-2024-0001"))
		case "1":
			return http.StatusOK, nil, nvdPage(3, vulnCVE("CVE-2024-0002"))
		default:
			return http.StatusOK, nil, nvdPage(3, vulnCVE("CVE-2024-0003"))
		}
	})
	a := newTestAdapter(base)
	a.RateLimit = 1
	a.RateWindow = 80 * time.Millisecond

	start := time.Now()
	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	elapsed := time.Since(start)
	if f.count() != 3 {
		t.Fatalf("期望 3 次请求，实际 %d 次", f.count())
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("期望限速生效（3 次请求至少耗时 2 个窗口），实际耗时 %v", elapsed)
	}
}

// TestFetch_PageParseErrorDoesNotAbortPage 单页内某条记录解析失败时跳过该条，不中断整页。
func TestFetch_PageParseErrorDoesNotAbortPage(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(3,
			vulnCVE("CVE-2024-0001"),
			`{"cve":{"id":"CVE-2024-0002","descriptions":"这不是数组"}}`,
			vulnCVE("CVE-2024-0003"),
		)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("期望 2 条可用记录，实际 %d 条", len(batch.Records))
	}
	if batch.Records[0].SourceID != "CVE-2024-0001" || batch.Records[1].SourceID != "CVE-2024-0003" {
		t.Fatalf("期望保留两条正常记录，实际 %q / %q",
			batch.Records[0].SourceID, batch.Records[1].SourceID)
	}
	if got := batch.Next.Extra[extraSkippedCount]; got != "1" {
		t.Fatalf("期望 skipped_count=1，实际 %q", got)
	}
	if got := batch.Next.Extra[extraFailedIDs]; !strings.Contains(got, "CVE-2024-0002") {
		t.Fatalf("期望 failed_ids 含 CVE-2024-0002，实际 %q", got)
	}
}

// TestFetch_RejectedStatus vulnStatus=Rejected → rejected，其余 → active。
func TestFetch_RejectedStatus(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(2,
			`{"cve":{"id":"CVE-2024-0001","vulnStatus":"Rejected"}}`,
			`{"cve":{"id":"CVE-2024-0002","vulnStatus":"Awaiting Analysis"}}`,
		)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if batch.Records[0].Status != "rejected" {
		t.Fatalf("期望 Rejected → rejected，实际 %q", batch.Records[0].Status)
	}
	if batch.Records[1].Status != "active" {
		t.Fatalf("期望 Awaiting Analysis → active，实际 %q", batch.Records[1].Status)
	}
}

// TestFetch_SkipsNonVulnerableAndNegatedCPE cpeMatch.vulnerable=false 与节点 negate=true 都跳过。
func TestFetch_SkipsNonVulnerableAndNegatedCPE(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, `{"cve":{"id":"CVE-2024-0001","configurations":[{"nodes":[
			{"operator":"OR","negate":true,"cpeMatch":[
				{"vulnerable":true,"criteria":"cpe:2.3:a:acme:excluded:1.0:*:*:*:*:*:*:*"}]},
			{"operator":"OR","negate":false,"cpeMatch":[
				{"vulnerable":false,"criteria":"cpe:2.3:a:acme:notvulnerable:1.0:*:*:*:*:*:*:*"}]}
		]}]}}`)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	if len(batch.Records[0].Affected) != 0 {
		t.Fatalf("期望不产出受影响产品，实际 %+v", batch.Records[0].Affected)
	}
}

// TestFetch_DefaultsClientTimeoutAndUserAgent 缺省 HTTP 客户端必须有超时与 UA。
func TestFetch_DefaultsClientTimeoutAndUserAgent(t *testing.T) {
	f, base := newTestServer(t, nil)
	a := New(base, nil, "", "")
	a.RateLimit = 100000

	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if got := f.header(0).Get("User-Agent"); got == "" {
		t.Fatalf("期望默认 User-Agent 非空")
	}
	if a.client().Timeout != defaultTimeout {
		t.Fatalf("期望默认超时 %v，实际 %v", defaultTimeout, a.client().Timeout)
	}
}

// TestFetch_NormalizesPrimaryID primary_id 必须经 domain.NormalizePrimaryID 归一。
func TestFetch_NormalizesPrimaryID(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, `{"cve":{"id":"cve-2024-9001"}}`)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(batch.Records))
	}
	if got := batch.Records[0].Vulnerability.PrimaryID; got != "CVE-2024-9001" {
		t.Fatalf("期望 primary_id=CVE-2024-9001，实际 %q", got)
	}
	if got := batch.Records[0].SourceID; got != "cve-2024-9001" {
		t.Fatalf("期望 SourceID 保留源内原值 cve-2024-9001，实际 %q", got)
	}
}

// TestFetch_CPEPlaceholderVendorBecomesEmptyString 厂商是占位时写空串（不得写占位原文）。
func TestFetch_CPEPlaceholderVendorBecomesEmptyString(t *testing.T) {
	_, base := newTestServer(t, func(idx int, q url.Values) (int, map[string]string, string) {
		return http.StatusOK, nil, nvdPage(1, `{"cve":{"id":"CVE-2024-0001","configurations":[{"nodes":[
			{"operator":"OR","negate":false,"cpeMatch":[
				{"vulnerable":true,"criteria":"cpe:2.3:a:*:widget:1.0:*:*:*:*:*:*:*"}]}]}]}}`)
	})
	a := newTestAdapter(base)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("抓取失败：%v", err)
	}
	if len(batch.Records) != 1 || len(batch.Records[0].Affected) != 1 {
		t.Fatalf("期望 1 条记录 1 个受影响产品，实际 %+v", batch.Records)
	}
	ap := batch.Records[0].Affected[0]
	if ap.Vendor != "" {
		t.Fatalf("厂商占位时 vendor 必须为空串，实际 %q", ap.Vendor)
	}
	if ap.Product != "widget" {
		t.Fatalf("期望 product=widget，实际 %q", ap.Product)
	}
}
