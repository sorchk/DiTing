package cvelistv5

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

// stubSource 描述一个假的 cvelistV5 数据源。
type stubSource struct {
	// deltaLog 是 /deltaLog.json 的响应体。
	deltaLog string
	// deltaLogPrev 是 /deltaLog_prev.json 的响应体。
	deltaLogPrev string
	// cves 是 CVE ID → CVE JSON 正文。
	cves map[string]string
	// etag 是 deltaLog.json 返回的 ETag。
	etag string
	// honorIfNoneMatch 为真时，命中 If-None-Match 的请求返回 304。
	honorIfNoneMatch bool
	// deltaStatus / cveStatus 非 0 时覆盖对应端点的响应状态码。
	deltaStatus int
	cveStatus   int
	// delay 是响应前的等待时间，用于测试上下文取消。
	delay time.Duration
}

// stubServer 是记录请求情况的假服务器。
type stubServer struct {
	*httptest.Server

	mu               sync.Mutex
	deltaRequests    int
	deltaServed      int
	deltaNotModified int
	prevRequests     int
	cveRequests      int
	cveIDs           []string
	lastIfNoneMatch  string
	lastUserAgent    string
}

func newStubServer(t *testing.T, src *stubSource) *stubServer {
	t.Helper()
	st := &stubServer{}
	mux := http.NewServeMux()

	mux.HandleFunc("/deltaLog.json", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.deltaRequests++
		st.lastIfNoneMatch = r.Header.Get("If-None-Match")
		st.lastUserAgent = r.Header.Get("User-Agent")
		st.mu.Unlock()

		if src.delay > 0 {
			time.Sleep(src.delay)
		}
		if src.honorIfNoneMatch && src.etag != "" &&
			r.Header.Get("If-None-Match") == src.etag {
			st.mu.Lock()
			st.deltaNotModified++
			st.mu.Unlock()
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if src.deltaStatus != 0 {
			w.WriteHeader(src.deltaStatus)
			return
		}
		st.mu.Lock()
		st.deltaServed++
		st.mu.Unlock()
		if src.etag != "" {
			w.Header().Set("ETag", src.etag)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, src.deltaLog)
	})

	mux.HandleFunc("/deltaLog_prev.json", func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		st.prevRequests++
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, src.deltaLogPrev)
	})

	mux.HandleFunc("/cves/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSuffix(path.Base(r.URL.Path), ".json")
		st.mu.Lock()
		st.cveRequests++
		st.cveIDs = append(st.cveIDs, id)
		st.mu.Unlock()
		if src.cveStatus != 0 {
			w.WriteHeader(src.cveStatus)
			return
		}
		body, ok := src.cves[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})

	st.Server = httptest.NewServer(mux)
	t.Cleanup(st.Close)
	return st
}

// readTestdata 读取 testdata 下的样例文件。
func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatalf("读取 testdata/%s 失败：%v", name, err)
	}
	return string(b)
}

// emptyDeltaLog 是"本周期没有变更"的 deltaLog。
const emptyDeltaLog = `{"deltaLog":{"version":"1.0","items":[]}}`

// findAffected 按版本区间原文查找受影响产品。
func findAffected(list []domain.AffectedProduct, raw string) (domain.AffectedProduct, bool) {
	for _, p := range list {
		if p.VersionRangeRaw == raw {
			return p, true
		}
	}
	return domain.AffectedProduct{}, false
}

// TestNew_Defaults 确认默认 BaseURL 与 UA 生效。
func TestNew_Defaults(t *testing.T) {
	a := New("", nil, "")
	if a.BaseURL != DefaultBaseURL {
		t.Fatalf("BaseURL = %q，期望 %q", a.BaseURL, DefaultBaseURL)
	}
	if a.UA == "" {
		t.Fatal("UA 不应为空")
	}
	if a.Name() != "cvelistv5" {
		t.Fatalf("Name() = %q，期望 cvelistv5", a.Name())
	}
}

// TestFetch_ReadsDeltaAndRecords 确认差集出的 CVE 会被抓取并解析成领域记录。
func TestFetch_ReadsDeltaAndRecords(t *testing.T) {
	st := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})

	a := New(st.URL, st.Client(), "DiTing-Test/1.0")
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("记录数 = %d，期望 1", len(batch.Records))
	}
	rec := batch.Records[0]
	if rec.Source != "cvelistv5" {
		t.Errorf("Source = %q，期望 cvelistv5", rec.Source)
	}
	if rec.SourceID != "CVE-2024-0001" {
		t.Errorf("SourceID = %q，期望 CVE-2024-0001", rec.SourceID)
	}
	if rec.Vulnerability.PrimaryID != "CVE-2024-0001" {
		t.Errorf("PrimaryID = %q，期望 CVE-2024-0001", rec.Vulnerability.PrimaryID)
	}
	if len(rec.Affected) == 0 {
		t.Fatal("Affected 不应为空")
	}
	for _, p := range rec.Affected {
		if p.Vendor == "" || p.Product == "" {
			t.Errorf("受影响产品缺少 vendor/product：%+v", p)
		}
		if strings.TrimSpace(p.VersionRangeRaw) == "" {
			t.Errorf("受影响产品的 VersionRangeRaw 不应为空：%+v", p)
		}
	}
	if got := rec.Affected[0].Vendor; got != "example inc" {
		t.Errorf("Vendor = %q，期望归一化后的 example inc", got)
	}
	if got := rec.Affected[0].Product; got != "widget" {
		t.Errorf("Product = %q，期望归一化后的 widget", got)
	}
	if len(rec.Raw) == 0 {
		t.Error("Raw 不应为空")
	}
	if rec.Vulnerability.Title != "Example Widget 远程代码执行漏洞" {
		t.Errorf("Title = %q，期望取 containers.cna.title", rec.Vulnerability.Title)
	}
	if rec.Vulnerability.PublishedAt == nil {
		t.Error("PublishedAt 不应为 nil")
	}
	if rec.Vulnerability.ModifiedAt == nil {
		t.Error("ModifiedAt 不应为 nil")
	}
	if rec.Vulnerability.CVSSv4Score == nil || *rec.Vulnerability.CVSSv4Score != 9.3 {
		t.Errorf("CVSSv4Score = %v，期望 9.3", rec.Vulnerability.CVSSv4Score)
	}
	if rec.Vulnerability.CVSSv4Vector == "" {
		t.Error("CVSSv4Vector 不应为空")
	}
}

// TestFetch_DeltaDiffSkipsUnchanged 确认两轮 deltaLog 相同时不产生记录。
func TestFetch_DeltaDiffSkipsUnchanged(t *testing.T) {
	body := readTestdata(t, "deltaLog.json")
	st := newStubServer(t, &stubSource{
		deltaLog:     body,
		deltaLogPrev: body,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})

	a := New(st.URL, st.Client(), "")
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("记录数 = %d，期望 0（deltaLog 与 deltaLog_prev 相同）", len(batch.Records))
	}
	st.mu.Lock()
	cveRequests := st.cveRequests
	st.mu.Unlock()
	if cveRequests != 0 {
		t.Errorf("CVE 请求数 = %d，期望 0（未变更不应抓取）", cveRequests)
	}
}

// TestFetch_CursorReusesEtag 确认带上 ETag 后走条件请求，304 时不重复下载全量 deltaLog。
func TestFetch_CursorReusesEtag(t *testing.T) {
	const etag = `W/"delta-v1"`
	st := newStubServer(t, &stubSource{
		deltaLog:         readTestdata(t, "deltaLog.json"),
		deltaLogPrev:     emptyDeltaLog,
		etag:             etag,
		honorIfNoneMatch: true,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})

	a := New(st.URL, st.Client(), "")
	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("首次 Fetch 返回错误：%v", err)
	}
	if len(first.Records) != 1 {
		t.Fatalf("首次抓取记录数 = %d，期望 1", len(first.Records))
	}
	if first.Next.Token != etag {
		t.Fatalf("Next.Token = %q，期望 %q", first.Next.Token, etag)
	}
	if got := first.Next.Extra[extraPendingIDs]; got != "CVE-2024-0001" {
		t.Fatalf("Next.Extra[%s] = %q，期望 CVE-2024-0001", extraPendingIDs, got)
	}

	// 第二轮带上 ETag：服务端返回 304，适配器不重新下载 deltaLog 正文。
	second, err := a.Fetch(context.Background(), first.Next)
	if err != nil {
		t.Fatalf("二次 Fetch 返回错误：%v", err)
	}
	if len(second.Records) != 1 {
		t.Fatalf("二次抓取记录数 = %d，期望 1（沿用游标里的变更集）", len(second.Records))
	}
	if second.Records[0].SourceID != "CVE-2024-0001" {
		t.Errorf("二次抓取 SourceID = %q，期望 CVE-2024-0001", second.Records[0].SourceID)
	}

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lastIfNoneMatch != etag {
		t.Errorf("If-None-Match = %q，期望 %q", st.lastIfNoneMatch, etag)
	}
	if st.deltaNotModified != 1 {
		t.Errorf("304 响应数 = %d，期望 1", st.deltaNotModified)
	}
	if st.deltaServed != 1 {
		t.Errorf("deltaLog 正文下发次数 = %d，期望 1（304 后不应重复下载全量）", st.deltaServed)
	}
}

// TestFetch_ParseSeverityAndCVSS 确认 CVSS v3 分数与严重等级解析正确。
func TestFetch_ParseSeverityAndCVSS(t *testing.T) {
	st := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})

	a := New(st.URL, st.Client(), "")
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	vuln := batch.Records[0].Vulnerability
	if vuln.CVSSv3Score == nil {
		t.Fatal("CVSSv3Score 不应为 nil")
	}
	if *vuln.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v，期望 9.8", *vuln.CVSSv3Score)
	}
	if vuln.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSSv3Vector = %q，期望 CNA 容器里的向量串", vuln.CVSSv3Vector)
	}
	if vuln.Severity != domain.SeverityCritical {
		t.Errorf("Severity = %q，期望 critical（上游为大写 CRITICAL，需归一化）", vuln.Severity)
	}
}

// TestFetch_CursorWithoutPendingFallsBackToFullDelta 确认游标里没有变更集时，
// 304 之后会退化为无条件再取一次 deltaLog，保证不漏抓。
func TestFetch_CursorWithoutPendingFallsBackToFullDelta(t *testing.T) {
	const etag = `W/"delta-v1"`
	st := newStubServer(t, &stubSource{
		deltaLog:         readTestdata(t, "deltaLog.json"),
		deltaLogPrev:     emptyDeltaLog,
		etag:             etag,
		honorIfNoneMatch: true,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})

	a := New(st.URL, st.Client(), "")
	watermark := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	batch, err := a.Fetch(context.Background(), etl.Cursor{Token: etag, LastModified: watermark})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("记录数 = %d，期望 1（304 且无变更集时应回退到全量 deltaLog）", len(batch.Records))
	}
	// 回退路径重新拿到了 deltaLog 正文，因此水位线可以正常前进到最新条目时间。
	wantWatermark := time.Date(2024, 1, 3, 0, 0, 0, 0, time.UTC)
	if !batch.Next.LastModified.Equal(wantWatermark) {
		t.Errorf("Next.LastModified = %v，期望 %v", batch.Next.LastModified, wantWatermark)
	}
}

// TestParse_SeverityFromADPUpperCase 确认只有 ADP 提供评分时大写 HIGH 被归一为 high。
func TestParse_SeverityFromADPUpperCase(t *testing.T) {
	raw := `{
      "dataType": "CVE_RECORD",
      "dataVersion": "5.0",
      "cveMetadata": {"cveId": "CVE-2024-0002", "state": "PUBLISHED"},
      "containers": {
        "cna": {"descriptions": [{"lang": "en", "value": "adp only"}]},
        "adp": [
          {
            "metrics": [
              {"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}
            ]
          }
        ]
      }
    }`
	rec, err := parseCVEDocument([]byte(raw), "CVE-2024-0002")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	if rec.Vulnerability.Severity != domain.SeverityHigh {
		t.Errorf("Severity = %q，期望 high（大写 HIGH 需归一化）", rec.Vulnerability.Severity)
	}
	if rec.Vulnerability.CVSSv3Score == nil || *rec.Vulnerability.CVSSv3Score != 7.5 {
		t.Errorf("CVSSv3Score = %v，期望 7.5", rec.Vulnerability.CVSSv3Score)
	}
}

// TestParse_RejectedState 确认 REJECTED 状态被归一为 rejected。
func TestParse_RejectedState(t *testing.T) {
	raw := strings.Replace(readTestdata(t, "cve-2024-0001.json"),
		`"state": "PUBLISHED"`, `"state": "REJECTED"`, 1)
	rec, err := parseCVEDocument([]byte(raw), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	if rec.Status != domain.StatusRejected {
		t.Errorf("Status = %q，期望 rejected", rec.Status)
	}
	if rec.Vulnerability.Status != domain.StatusRejected {
		t.Errorf("Vulnerability.Status = %q，期望 rejected", rec.Vulnerability.Status)
	}
	if got := rec.EffectiveStatus(); got != domain.StatusRejected {
		t.Errorf("EffectiveStatus = %q，期望 rejected", got)
	}
}

// TestParse_VersionRanges 确认 lessThan / lessThanOrEqual / 精确版本的映射。
func TestParse_VersionRanges(t *testing.T) {
	rec, err := parseCVEDocument([]byte(readTestdata(t, "cve-2024-0001.json")), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}

	exact, ok := findAffected(rec.Affected, "=1.0.0")
	if !ok {
		t.Fatalf("未找到精确版本记录，实际：%+v", rec.Affected)
	}
	if exact.VersionExact != "1.0.0" {
		t.Errorf("VersionExact = %q，期望 1.0.0", exact.VersionExact)
	}

	lt, ok := findAffected(rec.Affected, ">=2.0.0 <3.0.0")
	if !ok {
		t.Fatalf("未找到 lessThan 区间记录，实际：%+v", rec.Affected)
	}
	if lt.RangeKind != "semver" {
		t.Errorf("RangeKind = %q，期望 semver", lt.RangeKind)
	}
	if lt.VersionStart != "2.0.0" || lt.VersionEnd != "3.0.0" {
		t.Errorf("区间端点 = %q..%q，期望 2.0.0..3.0.0", lt.VersionStart, lt.VersionEnd)
	}
	if lt.VersionEndInclusive {
		t.Error("lessThan 的上界应为不含（VersionEndInclusive=false）")
	}

	lte, ok := findAffected(rec.Affected, ">=3.0.0 <=4.0.0")
	if !ok {
		t.Fatalf("未找到 lessThanOrEqual 区间记录，实际：%+v", rec.Affected)
	}
	if lte.RangeKind != "semver" {
		t.Errorf("RangeKind = %q，期望 semver", lte.RangeKind)
	}
	if lte.VersionEnd != "4.0.0" {
		t.Errorf("VersionEnd = %q，期望 4.0.0", lte.VersionEnd)
	}
	if !lte.VersionEndInclusive {
		t.Error("lessThanOrEqual 的上界应为含（VersionEndInclusive=true）")
	}

	// status=unaffected 的版本不应落库。
	if _, ok := findAffected(rec.Affected, "=5.0.0"); ok {
		t.Error("status=unaffected 的版本不应生成受影响产品")
	}
}

// TestParse_CWEFromCweIDAndDescription 确认 cweId 与仅有 description 两种写法都能抽取 CWE。
func TestParse_CWEFromCweIDAndDescription(t *testing.T) {
	raw := `{
      "dataType": "CVE_RECORD",
      "cveMetadata": {"cveId": "CVE-2024-0003", "state": "PUBLISHED"},
      "containers": {
        "cna": {
          "problemTypes": [
            {"descriptions": [{"lang": "en", "cweId": "CWE-79", "description": "CWE-79 ..."}]},
            {"descriptions": [{"lang": "en", "description": "CWE-1188 Incomplete Output"}]},
            {"descriptions": [{"lang": "en", "description": "NVD-CWE-noinfo"}]}
          ]
        }
      }
    }`
	rec, err := parseCVEDocument([]byte(raw), "CVE-2024-0003")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	got := rec.Vulnerability.CWEIDs
	if len(got) != 2 || got[0] != "CWE-79" || got[1] != "CWE-1188" {
		t.Fatalf("CWEIDs = %v，期望 [CWE-79 CWE-1188]", got)
	}
	if rec.Vulnerability.VulnType != "CWE-79" {
		t.Errorf("VulnType = %q，期望 CWE-79", rec.Vulnerability.VulnType)
	}
}

// TestParse_DescriptionPrefersEnglish 确认描述优先取 lang=en 的那条。
func TestParse_DescriptionPrefersEnglish(t *testing.T) {
	rec, err := parseCVEDocument([]byte(readTestdata(t, "cve-2024-0001.json")), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	if !strings.HasPrefix(rec.Vulnerability.Description, "A vulnerability in Example Widget") {
		t.Errorf("Description = %q，期望英文描述", rec.Vulnerability.Description)
	}
}

// TestParse_ReferencesDeduped 确认参考链接去重且保留原文。
func TestParse_ReferencesDeduped(t *testing.T) {
	rec, err := parseCVEDocument([]byte(readTestdata(t, "cve-2024-0001.json")), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	refs := rec.Vulnerability.RefURLs
	if len(refs) != 2 {
		t.Fatalf("RefURLs = %v，期望 2 条", refs)
	}
	if refs[0] != "https://example.com/advisories/CVE-2024-0001" {
		t.Errorf("RefURLs[0] = %q，期望保留原文", refs[0])
	}
}

// TestParse_ADPContainerDoesNotBreakMainFlow 确认 ADP 容器合并进受影响产品且不覆盖 CNA 的评分。
func TestParse_ADPContainerDoesNotBreakMainFlow(t *testing.T) {
	rec, err := parseCVEDocument([]byte(readTestdata(t, "cve-2024-0001.json")), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	if rec.Vulnerability.CVSSv3Score == nil || *rec.Vulnerability.CVSSv3Score != 9.8 {
		t.Errorf("CVSSv3Score = %v，期望 CNA 的 9.8（ADP 不应覆盖）", rec.Vulnerability.CVSSv3Score)
	}
	if _, ok := findAffected(rec.Affected, "=6.0.0"); !ok {
		t.Errorf("ADP 容器里的受影响产品未被合并：%+v", rec.Affected)
	}
}

// TestParse_MalformedADPDoesNotBreakRecord 确认 ADP 结构异常时主流程照常。
func TestParse_MalformedADPDoesNotBreakRecord(t *testing.T) {
	raw := `{
      "dataType": "CVE_RECORD",
      "cveMetadata": {"cveId": "CVE-2024-0004", "state": "PUBLISHED"},
      "containers": {
        "cna": {
          "title": "t",
          "descriptions": [{"lang": "en", "value": "d"}]
        },
        "adp": [
          {"affected": "这不是数组"},
          {"affected": [{"vendor": "v", "product": "p", "versions": [{"version": "1.0.0", "status": "affected"}]}]}
        ]
      }
    }`
	rec, err := parseCVEDocument([]byte(raw), "CVE-2024-0004")
	if err != nil {
		t.Fatalf("parseCVEDocument 返回错误：%v", err)
	}
	if rec.SourceID != "CVE-2024-0004" {
		t.Errorf("SourceID = %q，期望 CVE-2024-0004", rec.SourceID)
	}
	if len(rec.Affected) != 1 {
		t.Errorf("受影响产品数 = %d，期望 1（异常 ADP 应被跳过）", len(rec.Affected))
	}
}

// TestParse_InvalidJSON 确认非法 JSON 返回错误而不是 panic。
func TestParse_InvalidJSON(t *testing.T) {
	if _, err := parseCVEDocument([]byte("{这不是 JSON"), "CVE-2024-0001"); err == nil {
		t.Fatal("非法 JSON 应返回错误")
	}
}

// TestFetch_HTTPErrorReturnsError 确认上游非 2xx 时返回错误。
func TestFetch_HTTPErrorReturnsError(t *testing.T) {
	st := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		deltaStatus:  http.StatusInternalServerError,
	})
	a := New(st.URL, st.Client(), "")
	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err == nil {
		t.Fatal("deltaLog 返回 500 时应返回错误")
	}

	st2 := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		cveStatus:    http.StatusNotFound,
		cves:         map[string]string{},
	})
	a2 := New(st2.URL, st2.Client(), "")
	if _, err := a2.Fetch(context.Background(), etl.Cursor{}); err == nil {
		t.Fatal("CVE 文件返回 404 时应返回错误")
	}
}

// TestFetch_ContextCancelledReturnsError 确认上下文取消时返回错误。
func TestFetch_ContextCancelledReturnsError(t *testing.T) {
	st := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		cves: map[string]string{
			"CVE-2024-0001": readTestdata(t, "cve-2024-0001.json"),
		},
	})
	a := New(st.URL, st.Client(), "")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Fetch(ctx, etl.Cursor{}); err == nil {
		t.Fatal("上下文已取消时应返回错误")
	}

	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	st2 := newStubServer(t, &stubSource{
		deltaLog:     readTestdata(t, "deltaLog.json"),
		deltaLogPrev: emptyDeltaLog,
		delay:        300 * time.Millisecond,
	})
	a2 := New(st2.URL, st2.Client(), "")
	if _, err := a2.Fetch(ctx2, etl.Cursor{}); err == nil {
		t.Fatal("请求超时时应返回错误")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Logf("超时错误：%v", err)
	}
}

// TestFetch_SendsUserAgent 确认请求带 UA。
func TestFetch_SendsUserAgent(t *testing.T) {
	st := newStubServer(t, &stubSource{
		deltaLog:     emptyDeltaLog,
		deltaLogPrev: emptyDeltaLog,
	})
	a := New(st.URL, st.Client(), "DiTing-Test/1.0")
	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.lastUserAgent != "DiTing-Test/1.0" {
		t.Errorf("User-Agent = %q，期望 DiTing-Test/1.0", st.lastUserAgent)
	}
}

// TestSplitCVEID 确认 CVE ID 到仓库目录的换算。
func TestSplitCVEID(t *testing.T) {
	cases := []struct {
		id   string
		year string
		dir  string
	}{
		{"CVE-2024-0001", "2024", "0001"},
		{"CVE-2024-1234", "2024", "1234"},
		{"CVE-2024-12345", "2024", "2345"},
		{"cve-2023-0010", "2023", "0010"},
	}
	for _, c := range cases {
		year, dir := splitCVEID(c.id)
		if year != c.year || dir != c.dir {
			t.Errorf("splitCVEID(%q) = (%q, %q)，期望 (%q, %q)", c.id, year, dir, c.year, c.dir)
		}
	}
}

// TestCVEURL 确认 CVE 记录路径拼接正确。
func TestCVEURL(t *testing.T) {
	a := New("https://example.test/base/", nil, "")
	want := "https://example.test/base/cves/2024/0001/CVE-2024-0001.json"
	if got := a.cveURL("CVE-2024-0001"); got != want {
		t.Errorf("cveURL = %q，期望 %q", got, want)
	}
}

// TestNormalizeRangeKind 确认版本区间类型只认小写 semver/cpe，其余归一为 unknown。
func TestNormalizeRangeKind(t *testing.T) {
	cases := map[string]string{
		"semver":  "semver",
		"SEMVER":  "semver",
		" cpe ":   "cpe",
		"CPE":     "cpe",
		"":        "unknown",
		"unknown": "unknown",
		"verilog": "unknown",
	}
	for in, want := range cases {
		if got := domain.NormalizeRangeKind(in); got != want {
			t.Errorf("domain.NormalizeRangeKind(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestDiffDeltaItems 确认差集与水位线过滤的行为。
func TestDiffDeltaItems(t *testing.T) {
	current := []deltaItem{
		{CVEID: "CVE-2024-0002", DateUpdated: "2024-02-01T00:00:00.000Z"},
		{CVEID: "CVE-2024-0001", DateUpdated: "2024-01-03T00:00:00.000Z"},
	}
	prev := []deltaItem{
		{CVEID: "CVE-2024-0001", DateUpdated: "2024-01-03T00:00:00.000Z"},
	}

	// 没有水位线：只取差集。
	got := diffDeltaItems(current, prev, time.Time{})
	if len(got) != 1 || got[0] != "CVE-2024-0002" {
		t.Fatalf("diffDeltaItems = %v，期望 [CVE-2024-0002]", got)
	}

	// 水位线早于条目更新时间：两轮都取。
	watermark := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	got = diffDeltaItems(current, prev, watermark)
	if len(got) != 2 {
		t.Fatalf("diffDeltaItems = %v，期望 2 条", got)
	}
}
