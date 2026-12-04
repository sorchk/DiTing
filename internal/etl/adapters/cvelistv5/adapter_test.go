package cvelistv5

import (
	"context"
	"encoding/json"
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
	"github.com/diting/diting/internal/etl/adapters/cvelistv5/cverec"
)

// upstreamPrefix 是夹具里 githubLink 使用的上游地址前缀。
//
// 测试时把它整体替换成 httptest 服务器地址，因此**零外网**。
const upstreamPrefix = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"

// recordFixtures 是测试用到的 CVE 记录夹具（按文件名对应 CVE ID）。
var recordFixtures = []string{
	"cve-2024-0001.json",
	"cve-2024-0002.json",
	"cve-2024-0003.json",
	"cve-2024-0004.json",
	"cve-2024-0005.json",
	"cve-2024-0006.json",
	"cve-2024-12345.json",
	"cve-2026-120376.json",
}

// fakeUpstream 模拟上游：清单 + CVE 记录。
type fakeUpstream struct {
	// server 是测试服务器。
	server *httptest.Server
	// manifest 是增量清单正文（已把上游前缀替换成本服务器地址）。
	manifest []byte
	// manifestStatus 是清单的 HTTP 状态码（200 或 304）。
	manifestStatus int
	// etag 是清单的 ETag 响应头。
	etag string
	// lastModified 是清单的 Last-Modified 响应头。
	lastModified string
	// records 是 CVE ID → 记录正文。
	records map[string][]byte
	// failures 是 CVE ID → 剩余失败次数（每被请求一次减一）。
	failures map[string]int

	mu sync.Mutex
	// requests 记录所有被请求的路径。
	requests []string
	// ifNoneMatch / ifModifiedSince 记录最近一次清单请求的条件头。
	ifNoneMatch     string
	ifModifiedSince string
	// inflight / maxInflight 统计并发请求数。
	inflight    int
	maxInflight int
}

// newFakeUpstream 起一个假上游服务器并装好夹具。
func newFakeUpstream(t *testing.T) *fakeUpstream {
	t.Helper()
	f := &fakeUpstream{
		manifestStatus: http.StatusOK,
		etag:           `"delta-log-etag-v1"`,
		lastModified:   "Fri, 04 Dec 2026 08:28:44 GMT",
		records:        map[string][]byte{},
		failures:       map[string]int{},
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)

	for _, name := range recordFixtures {
		raw := loadFixture(t, name)
		f.records["CVE-"+strings.TrimSuffix(strings.TrimPrefix(name, "cve-"), ".json")] = raw
	}

	manifest := loadFixture(t, "deltaLog.json")
	f.manifest = []byte(strings.ReplaceAll(string(manifest), upstreamPrefix, f.server.URL))
	return f
}

// URL 返回服务器地址。
func (f *fakeUpstream) URL() string { return f.server.URL }

// handle 处理请求。
func (f *fakeUpstream) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.URL.Path)
	f.inflight++
	if f.inflight > f.maxInflight {
		f.maxInflight = f.inflight
	}
	f.mu.Unlock()

	defer func() {
		f.mu.Lock()
		f.inflight--
		f.mu.Unlock()
	}()

	// 让并发窗口可观测：短暂停顿，保证并发请求真的重叠。
	time.Sleep(15 * time.Millisecond)

	if r.URL.Path == "/"+manifestPath {
		f.mu.Lock()
		f.ifNoneMatch = r.Header.Get("If-None-Match")
		f.ifModifiedSince = r.Header.Get("If-Modified-Since")
		f.mu.Unlock()
		f.mu.Lock()
		status, etag, lastMod, body := f.manifestStatus, f.etag, f.lastModified, f.manifest
		f.mu.Unlock()
		if status == http.StatusNotModified {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		if lastMod != "" {
			w.Header().Set("Last-Modified", lastMod)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
		return
	}

	id := strings.TrimSuffix(path.Base(r.URL.Path), ".json")
	f.mu.Lock()
	remaining := f.failures[id]
	if remaining > 0 {
		f.failures[id] = remaining - 1
	}
	raw, ok := f.records[id]
	f.mu.Unlock()

	if remaining > 0 {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// requestPaths 返回已请求的路径快照。
func (f *fakeUpstream) requestPaths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.requests))
	copy(out, f.requests)
	return out
}

// countRequests 统计某个路径被请求的次数。
func (f *fakeUpstream) countRequests(p string) int {
	n := 0
	for _, req := range f.requestPaths() {
		if req == p {
			n++
		}
	}
	return n
}

// maxConcurrent 返回观察到的最大并发请求数。
func (f *fakeUpstream) maxConcurrent() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.maxInflight
}

// lastIfNoneMatch 返回最近一次清单请求的 If-None-Match 头。
func (f *fakeUpstream) lastIfNoneMatch() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ifNoneMatch
}

// lastIfModifiedSince 返回最近一次清单请求的 If-Modified-Since 头。
func (f *fakeUpstream) lastIfModifiedSince() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ifModifiedSince
}

// loadFixture 读取 testdata 下的夹具。
func loadFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path.Join("testdata", name))
	if err != nil {
		t.Fatalf("读取夹具 %s 失败：%v", name, err)
	}
	return raw
}

// newAdapter 造一个指向假上游的适配器（重试退避压到最小，测试更快）。
func newAdapter(f *fakeUpstream) *Adapter {
	a := New(f.URL(), &http.Client{Timeout: 5 * time.Second}, "DiTing-ETL/test")
	a.RetryBase = time.Millisecond
	return a
}

// recordIDs 返回记录列表的 SourceID。
func recordIDs(recs []domain.SourceRecord) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.SourceID)
	}
	return out
}

// containsID 判断列表里是否含某个 ID。
func containsID(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// TestDeltaLogFixtureKeepsUpstreamShape 是**契约测试**：锁住上游清单的真实形状。
//
// 上游（2026-12-04 实测）清单的要点：
//   - 顶层是 JSON **数组**，不是对象；
//   - 每个批次有 fetchTime / numberOfChanges / new / updated / error；
//   - 每个条目都有 cveId / cveOrgLink / githubLink / dateUpdated；
//   - githubLink 指向 cves/<年份>/<编号去掉末3位>xxx/<CVE-ID>.json。
//
// 形状一变（例如上游改回对象、或去掉 githubLink），本测试立刻失败。
func TestDeltaLogFixtureKeepsUpstreamShape(t *testing.T) {
	raw := loadFixture(t, "deltaLog.json")

	// 顶层必须是数组：能解析成切片，且不能解析成对象。
	var batches []deltaBatch
	if err := json.Unmarshal(raw, &batches); err != nil {
		t.Fatalf("清单顶层不是 JSON 数组：%v", err)
	}
	var asObject map[string]json.RawMessage
	if err := json.Unmarshal(raw, &asObject); err == nil {
		t.Fatalf("清单顶层被解析成对象，上游形状应为数组")
	}
	if len(batches) == 0 {
		t.Fatalf("清单里没有任何批次")
	}

	total := 0
	for _, b := range batches {
		if strings.TrimSpace(b.FetchTime) == "" {
			t.Errorf("批次缺少 fetchTime")
		}
		if b.NumberOfChanges == 0 {
			t.Errorf("批次 numberOfChanges = 0")
		}
		for _, e := range append(append([]deltaEntry{}, b.New...), b.Updated...) {
			total++
			if strings.TrimSpace(e.CVEID) == "" {
				t.Errorf("条目缺少 cveId")
			}
			if strings.TrimSpace(e.GitHubLink) == "" {
				t.Errorf("条目 %s 缺少 githubLink", e.CVEID)
			}
			if strings.TrimSpace(e.DateUpdated) == "" {
				t.Errorf("条目 %s 缺少 dateUpdated", e.CVEID)
			}
			// githubLink 路径必须符合上游目录规则（仅作交叉校验，不用于拼 URL）。
			wantPath := upstreamRecordPath(e.CVEID)
			gotPath := strings.TrimPrefix(e.GitHubLink, upstreamPrefix)
			if gotPath != wantPath {
				t.Errorf("条目 %s 的 githubLink 路径 = %q，期望 %q", e.CVEID, gotPath, wantPath)
			}
		}
	}
	if total != 6 {
		t.Errorf("夹具条目总数 = %d，期望 6", total)
	}
}

// upstreamRecordPath 按上游目录规则算出记录路径（仅用于交叉校验）。
func upstreamRecordPath(cveID string) string {
	parts := strings.Split(cveID, "-")
	if len(parts) != 3 {
		return ""
	}
	year := parts[1]
	num := parts[2]
	if len(num) <= 3 {
		return ""
	}
	return "/cves/" + year + "/" + num[:len(num)-3] + "xxx/" + cveID + ".json"
}

// TestFetch_ReadsRealDeltaLogArrayShape 验证适配器按真实上游形状工作：
// 清单走固定路径 cves/deltaLog.json，条目按自带的 githubLink 取址。
func TestFetch_ReadsRealDeltaLogArrayShape(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 6 {
		t.Fatalf("取到记录数 = %d，期望 6", len(batch.Records))
	}

	paths := f.requestPaths()
	if f.countRequests("/"+manifestPath) != 1 {
		t.Errorf("清单请求次数 = %d，期望 1（路径 %s）", f.countRequests("/"+manifestPath), manifestPath)
	}
	// 上游没有 deltaLog.json / deltaLog_prev.json，绝不能请求。
	for _, p := range paths {
		if p == "/deltaLog.json" || p == "/deltaLog_prev.json" {
			t.Errorf("请求了上游不存在的清单路径 %q", p)
		}
	}

	// 每条记录必须按条目自带的 githubLink 取址（不得自行拼路径）。
	for _, id := range []string{
		"CVE-2026-120376",
		"CVE-2024-12345",
		"CVE-2024-0001",
		"CVE-2024-0002",
		"CVE-2024-0003",
		"CVE-2024-0004",
	} {
		want := upstreamRecordPath(id)
		if f.countRequests(want) != 1 {
			t.Errorf("记录 %s 的请求路径 %q 次数 = %d，期望 1", id, want, f.countRequests(want))
		}
	}
	// 旧实现用"年份+末4位"拼出来的路径必须是 0 次。
	if f.countRequests("/cves/2026/0376/CVE-2026-120376.json") != 0 {
		t.Errorf("请求了自拼的错误路径")
	}
}

// TestFetch_ZeroWatermarkTakesAllEntries 验证零水位线（首次同步）取窗口内全部条目。
func TestFetch_ZeroWatermarkTakesAllEntries(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 6 {
		t.Fatalf("零水位线取到记录数 = %d，期望 6（窗口内全部条目）", len(batch.Records))
	}
	// 水位线 = 本轮所选条目的最大 dateUpdated（不得抬到 max+ε）。
	wantWatermark, _ := cverec.ParseTime("2026-12-04T08:28:44.538Z")
	if !batch.Next.LastModified.Equal(wantWatermark) {
		t.Errorf("水位线 = %s，期望 %s（条目 dateUpdated 的最大值）",
			batch.Next.LastModified.Format(time.RFC3339Nano), wantWatermark.Format(time.RFC3339Nano))
	}
}

// TestFetch_IncludesEqualWatermarkEntries 验证 dateUpdated **等于**水位线的条目也要取。
//
// 水位线取 2026-12-04T08:28:44.538Z，该时刻有两条条目；若把 ">=" 写成 ">"，
// 这两条会被漏掉（本测试即用于捕获该变异）。
func TestFetch_IncludesEqualWatermarkEntries(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	watermark, _ := cverec.ParseTime("2026-12-04T08:28:44.538Z")
	batch, err := a.Fetch(context.Background(), etl.Cursor{LastModified: watermark})
	if err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("取到记录数 = %d，期望 2（dateUpdated 等于水位线的两条）", len(batch.Records))
	}
	ids := recordIDs(batch.Records)
	for _, want := range []string{"CVE-2026-120376", "CVE-2024-12345"} {
		if !containsID(ids, want) {
			t.Errorf("记录列表 %v 缺少 %s（等号漏抓）", ids, want)
		}
	}
}

// TestFetch_SkipsFailedRecordAndContinues 验证单条失败不中断整批，
// 且失败 ID 进 failed_ids、跳过条数进 skipped_count。
func TestFetch_SkipsFailedRecordAndContinues(t *testing.T) {
	f := newFakeUpstream(t)
	f.failures["CVE-2024-0002"] = 99
	a := newAdapter(f)

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("单条失败不应中断整批，却返回错误：%v", err)
	}
	if len(batch.Records) != 5 {
		t.Fatalf("取到记录数 = %d，期望 5（1 条失败被跳过）", len(batch.Records))
	}
	failed := decodeIDs(batch.Next.Extra[extraFailedIDs])
	if !containsID(failed, "CVE-2024-0002") {
		t.Errorf("failed_ids = %v，缺少 CVE-2024-0002", failed)
	}
	if len(failed) != 1 {
		t.Errorf("failed_ids = %v，期望只有 1 条", failed)
	}
	if batch.Next.Extra[extraSkippedCount] != "1" {
		t.Errorf("skipped_count = %q，期望 \"1\"", batch.Next.Extra[extraSkippedCount])
	}
	// 失败条目必须被重试过：1 次首发 + 3 次重试 = 4 次请求。
	if n := f.countRequests(upstreamRecordPath("CVE-2024-0002")); n != 4 {
		t.Errorf("失败记录请求次数 = %d，期望 4（首发 1 次 + 重试 3 次）", n)
	}
}

// TestFetch_FailRatioAboveThresholdFailsBatch 验证失败率超阈值时整批报错。
func TestFetch_FailRatioAboveThresholdFailsBatch(t *testing.T) {
	f := newFakeUpstream(t)
	f.failures["CVE-2024-0002"] = 99
	f.failures["CVE-2024-0003"] = 99
	a := newAdapter(f)

	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err == nil {
		t.Fatalf("失败率 2/6 超过阈值 20%%，应当整批报错")
	}
}

// TestFetch_RetriesFailedIDsNextRound 验证上一轮失败的条目下一轮会被重试。
//
// CVE-2024-0002 的 dateUpdated 是窗口里最旧的（2026-11-20），第一轮失败后
// 水位线已推进到最新，第二轮仅靠水位线不会选它 —— 必须靠 failed_entries 重试。
func TestFetch_RetriesFailedIDsNextRound(t *testing.T) {
	f := newFakeUpstream(t)
	f.failures["CVE-2024-0002"] = 99
	a := newAdapter(f)

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一轮 Fetch 返回错误：%v", err)
	}
	if containsID(recordIDs(first.Records), "CVE-2024-0002") {
		t.Fatalf("第一轮不应取到失败的记录")
	}

	// 第二轮：上游恢复正常。
	f.mu.Lock()
	f.failures["CVE-2024-0002"] = 0
	f.mu.Unlock()

	second, err := a.Fetch(context.Background(), first.Next)
	if err != nil {
		t.Fatalf("第二轮 Fetch 返回错误：%v", err)
	}
	ids := recordIDs(second.Records)
	if !containsID(ids, "CVE-2024-0002") {
		t.Errorf("第二轮记录 = %v，缺少待重试的 CVE-2024-0002", ids)
	}
	if len(ids) != 3 {
		t.Errorf("第二轮记录数 = %d，期望 3（水位线内 2 条 + 重试 1 条）", len(ids))
	}
	if len(decodeIDs(second.Next.Extra[extraFailedIDs])) != 0 {
		t.Errorf("第二轮 failed_ids = %v，期望为空", decodeIDs(second.Next.Extra[extraFailedIDs]))
	}
}

// TestFetch_NotModifiedRetriesOnlyFailedEntries 验证命中 304 时**只重试未成功的条目**，
// 已成功的条目不会重复下载（清单是变更记录集合，不是待办队列）。
func TestFetch_NotModifiedRetriesOnlyFailedEntries(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	// 让 CVE-2024-0001 第一轮的所有重试都失败（失败次数设大，
	// 覆盖适配器的 3 次指数退避重试）。
	f.mu.Lock()
	f.failures["CVE-2024-0001"] = 99
	f.mu.Unlock()

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一轮 Fetch 返回错误：%v", err)
	}
	failed := decodeIDs(first.Next.Extra[extraFailedIDs])
	if len(failed) != 1 || failed[0] != "CVE-2024-0001" {
		t.Fatalf("第一轮 failed_ids = %v，期望 [CVE-2024-0001]", failed)
	}
	firstRecordReqs := f.requestPaths()
	successPath := "/cves/2024/12xxx/CVE-2024-12345.json"

	// 第二轮：上游返回 304，同时那条失败记录恢复可读。
	f.mu.Lock()
	f.manifestStatus = http.StatusNotModified
	f.failures["CVE-2024-0001"] = 0
	f.mu.Unlock()

	cur := first.Next
	cur.Extra["custom_key"] = "custom_value"

	second, err := a.Fetch(context.Background(), cur)
	if err != nil {
		t.Fatalf("304 轮次 Fetch 返回错误：%v", err)
	}
	// 只有失败的那条被重试并成功。
	if len(second.Records) != 1 {
		t.Fatalf("304 轮次记录数 = %d，期望 1（只重试失败条目）", len(second.Records))
	}
	if second.Records[0].SourceID != "CVE-2024-0001" {
		t.Errorf("304 轮次记录 ID = %q，期望 CVE-2024-0001", second.Records[0].SourceID)
	}
	if len(decodeIDs(second.Next.Extra[extraFailedIDs])) != 0 {
		t.Errorf("304 轮次 failed_ids = %v，期望为空", decodeIDs(second.Next.Extra[extraFailedIDs]))
	}
	// 已成功的条目不得被重复下载。
	if n := f.countRequests(successPath); n != 1 {
		t.Errorf("%s 被请求 %d 次，期望 1 次（已成功的条目不应重复下载）", successPath, n)
	}
	// 清单每轮请求一次（第二轮是 304 条件请求，无正文）。
	if n := f.countRequests("/" + manifestPath); n != 2 {
		t.Errorf("清单被请求 %d 次，期望 2 次（每轮一次）", n)
	}
	if len(firstRecordReqs) == 0 {
		t.Error("第一轮没有任何请求")
	}
	// 游标扩展字段只合并不覆盖。
	if second.Next.Extra["custom_key"] != "custom_value" {
		t.Errorf("游标扩展字段被整体覆盖清空：custom_key = %q", second.Next.Extra["custom_key"])
	}
	if second.Next.ETag != first.Next.ETag {
		t.Errorf("304 后 ETag = %q，期望沿用 %q", second.Next.ETag, first.Next.ETag)
	}
}

// TestFetch_NotModifiedWithoutFailuresIsNoop 验证 304 且没有失败条目时，
// 本轮是空操作：不下载记录、不重下清单、不动水位线。
func TestFetch_NotModifiedWithoutFailuresIsNoop(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一轮 Fetch 返回错误：%v", err)
	}
	if len(first.Records) == 0 {
		t.Fatal("第一轮没有记录")
	}
	firstPaths := f.requestPaths()

	f.mu.Lock()
	f.manifestStatus = http.StatusNotModified
	f.mu.Unlock()

	// 旧游标里可能残留早期口径的 pending_* 字段，必须被清掉。
	stale := first.Next
	stale.Extra[extraPendingIDs] = `["CVE-2024-0002"]`
	stale.Extra[extraPendingEntries] = `[{"cveId":"CVE-2024-0002"}]`

	second, err := a.Fetch(context.Background(), stale)
	if err != nil {
		t.Fatalf("304 轮次 Fetch 返回错误：%v", err)
	}
	if len(second.Records) != 0 {
		t.Errorf("304 轮次记录数 = %d，期望 0", len(second.Records))
	}
	if !second.Next.LastModified.Equal(first.Next.LastModified) {
		t.Errorf("304 轮次水位线 = %v，期望不变 %v", second.Next.LastModified, first.Next.LastModified)
	}
	// 清单每轮请求一次（第二轮是 304 条件请求，无正文）。
	if n := f.countRequests("/" + manifestPath); n != 2 {
		t.Errorf("清单被请求 %d 次，期望 2 次（每轮一次）", n)
	}
	// 304 轮次不得新增任何记录请求：请求总数必须与第一轮结束时相同。
	if n := len(f.requestPaths()); n != len(firstPaths)+1 {
		t.Errorf("第二轮新增请求数 = %d，期望 1（只有清单的 304 条件请求）", n-len(firstPaths))
	}
	if len(second.Next.Extra[extraFailedIDs]) != 0 {
		t.Errorf("failed_ids = %v，期望为空", second.Next.Extra[extraFailedIDs])
	}
	// 旧游标残留的 pending_* 字段必须被清掉。
	if second.Next.Extra[extraPendingIDs] != "" || second.Next.Extra[extraPendingEntries] != "" {
		t.Errorf("pending_* 残留：%v", second.Next.Extra)
	}
}

// TestFetch_SendsConditionalHeaders 验证条件请求：优先 If-None-Match。
func TestFetch_SendsConditionalHeaders(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)

	first, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("第一轮 Fetch 返回错误：%v", err)
	}
	if got := f.lastIfNoneMatch(); got != "" {
		t.Errorf("首轮不应发送 If-None-Match，实际 %q", got)
	}

	if _, err := a.Fetch(context.Background(), first.Next); err != nil {
		t.Fatalf("第二轮 Fetch 返回错误：%v", err)
	}
	if got := f.lastIfNoneMatch(); got != first.Next.ETag {
		t.Errorf("If-None-Match = %q，期望 %q", got, first.Next.ETag)
	}
	if got := f.lastIfModifiedSince(); got != "" {
		t.Errorf("有 ETag 时不应再发 If-Modified-Since，实际 %q", got)
	}

	// 没有 ETag 时改用 Last-Modified + If-Modified-Since。
	noETag := first.Next
	noETag.ETag = ""
	if _, err := a.Fetch(context.Background(), noETag); err != nil {
		t.Fatalf("第三轮 Fetch 返回错误：%v", err)
	}
	if got := f.lastIfModifiedSince(); got != first.Next.Token {
		t.Errorf("If-Modified-Since = %q，期望 %q", got, first.Next.Token)
	}
	if got := f.lastIfNoneMatch(); got != "" {
		t.Errorf("没有 ETag 时不应发送 If-None-Match，实际 %q", got)
	}
}

// TestFetch_RespectsConcurrencyLimit 验证记录级并发上限生效。
func TestFetch_RespectsConcurrencyLimit(t *testing.T) {
	f := newFakeUpstream(t)
	a := newAdapter(f)
	a.Concurrency = 3

	if _, err := a.Fetch(context.Background(), etl.Cursor{}); err != nil {
		t.Fatalf("Fetch 返回错误：%v", err)
	}
	if got := f.maxConcurrent(); got > 3 {
		t.Errorf("最大并发请求数 = %d，超过上限 3", got)
	}
}

// TestAdapter_ClientAlwaysHasTimeout 验证 HTTP 客户端一定带超时。
func TestAdapter_ClientAlwaysHasTimeout(t *testing.T) {
	a := New("https://example.invalid", nil, "")
	if a.client().Timeout <= 0 {
		t.Errorf("缺省客户端没有超时：%v", a.client().Timeout)
	}
	a2 := New("https://example.invalid", &http.Client{}, "")
	if a2.client().Timeout <= 0 {
		t.Errorf("无超时客户端没有被补上超时：%v", a2.client().Timeout)
	}
}

// TestFetch_AppliesCVSSV4Severity 验证只有 cvssV4_0 的记录也会写 severity。
func TestFetch_AppliesCVSSV4Severity(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0002.json"), "CVE-2024-0002")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if rec.Vulnerability.Severity == domain.SeverityUnknown || rec.Vulnerability.Severity == "" {
		t.Errorf("只有 cvssV4_0 的记录 severity = %q，期望具体等级", rec.Vulnerability.Severity)
	}
	if rec.Vulnerability.Severity != domain.SeverityHigh {
		t.Errorf("severity = %q，期望 high", rec.Vulnerability.Severity)
	}
	if rec.Vulnerability.CVSSv4Score == nil {
		t.Errorf("CVSSv4Score 为空")
	}
	if rec.Vulnerability.CVSSv3Score != nil {
		t.Errorf("CVSSv3Score = %v，期望为空（该记录只有 v4）", *rec.Vulnerability.CVSSv3Score)
	}
}

// TestParse_DefaultStatusAffectedWithoutVersions 验证 defaultStatus=affected
// 且 versions[] 为空时仍产出受影响行（版本未知）。
func TestParse_DefaultStatusAffectedWithoutVersions(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0003.json"), "CVE-2024-0003")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 1 {
		t.Fatalf("受影响行数 = %d，期望 1", len(rec.Affected))
	}
	row := rec.Affected[0]
	if row.RangeKind != string(domain.RangeKindUnknown) {
		t.Errorf("range_kind = %q，期望 unknown", row.RangeKind)
	}
	if row.VersionExact != "" {
		t.Errorf("version_exact = %q，期望留空", row.VersionExact)
	}
	if row.VersionRangeRaw == "" {
		t.Errorf("version_range_raw 为空，应由 EnsureVersionRangeRaw 兜底")
	}
	if row.Vendor != domain.NormalizeVendor("Example") {
		t.Errorf("vendor = %q，期望归一化值", row.Vendor)
	}
}

// TestParse_DefaultStatusUnaffectedNoRow 验证 defaultStatus=unaffected（或缺失）
// 时不产出行，只有 versions[] 里显式 status=affected 才产出。
func TestParse_DefaultStatusUnaffectedNoRow(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0004.json"), "CVE-2024-0004")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 0 {
		t.Errorf("受影响行数 = %d，期望 0（defaultStatus=unaffected / 缺失都不出行）", len(rec.Affected))
	}

	// 例外：defaultStatus=unaffected 但 versions[] 里有 status=affected → 出行。
	rec2, err := cverec.Parse(loadFixture(t, "cve-2024-0002.json"), "CVE-2024-0002")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec2.Affected) != 1 {
		t.Fatalf("受影响行数 = %d，期望 1（versions 里显式 status=affected）", len(rec2.Affected))
	}
}

// TestParse_VersionComparisonPrefix 验证 version 里的比较前缀被解析成 start/end，
// 且整串比较表达式不写进 version_exact / version_range_raw。
func TestParse_VersionComparisonPrefix(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0005.json"), "CVE-2024-0005")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 2 {
		t.Fatalf("受影响行数 = %d，期望 2", len(rec.Affected))
	}
	row := rec.Affected[0]
	if row.VersionStart != "8.0.0" {
		t.Errorf("version_start = %q，期望 8.0.0", row.VersionStart)
	}
	if row.VersionStartExclusive {
		t.Errorf("version_start_exclusive = true，期望 false（>= 是含下界）")
	}
	if row.VersionEnd != "8.10.2" {
		t.Errorf("version_end = %q，期望 8.10.2", row.VersionEnd)
	}
	if row.VersionEndInclusive {
		t.Errorf("version_end_inclusive = true，期望 false（< 不含上界）")
	}
	if row.VersionExact != "" {
		t.Errorf("version_exact = %q，期望留空", row.VersionExact)
	}
	if strings.Contains(row.VersionRangeRaw, ",") || strings.Contains(row.VersionRangeRaw, ">= 8.0.0") {
		t.Errorf("version_range_raw = %q，污染了整串比较表达式", row.VersionRangeRaw)
	}
	if row.RangeKind != string(domain.RangeKindSemver) {
		t.Errorf("range_kind = %q，期望 semver", row.RangeKind)
	}
}

// TestParse_LessThanStarMeansNoUpperBound 验证 lessThan="*" 表示无上界。
func TestParse_LessThanStarMeansNoUpperBound(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0005.json"), "CVE-2024-0005")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 2 {
		t.Fatalf("受影响行数 = %d，期望 2", len(rec.Affected))
	}
	row := rec.Affected[1]
	if row.VersionStart != "9.0.0" {
		t.Errorf("version_start = %q，期望 9.0.0", row.VersionStart)
	}
	if row.VersionEnd != "" {
		t.Errorf("version_end = %q，期望为空（lessThan=\"*\" 表示无上界）", row.VersionEnd)
	}
	if strings.Contains(row.VersionRangeRaw, "*") {
		t.Errorf("version_range_raw = %q，不该包含 \"*\"", row.VersionRangeRaw)
	}
}

// TestParse_VendorNormalizedAcrossCNAAndADP 验证 CNA 与 ADP 的 vendor 都走
// domain.NormalizeVendor（不另写一套归一规则）。
func TestParse_VendorNormalizedAcrossCNAAndADP(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0006.json"), "CVE-2024-0006")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 2 {
		t.Fatalf("受影响行数 = %d，期望 2（CNA 与 ADP 归一后去重剩 2 行）", len(rec.Affected))
	}
	row := rec.Affected[0]
	if row.Vendor != domain.NormalizeVendor("Pure Storage") {
		t.Errorf("vendor = %q，期望 %q", row.Vendor, domain.NormalizeVendor("Pure Storage"))
	}
	if row.Vendor == "Pure Storage" {
		t.Errorf("vendor 未归一化")
	}
	if row.Product != domain.NormalizeProduct("FlashArray") {
		t.Errorf("product = %q，期望 %q", row.Product, domain.NormalizeProduct("FlashArray"))
	}
	// CNA 与 ADP 写法不同（"PURE STORAGE" vs "Pure Storage"）→ 归一后应落到同一行。
	if rec.Affected[1].Vendor != domain.NormalizeVendor("purestorage") {
		t.Errorf("ADP vendor = %q，期望 %q", rec.Affected[1].Vendor, domain.NormalizeVendor("purestorage"))
	}
	// 标题回退：CNA 没有 title 时用 ADP 的。
	if !strings.Contains(rec.Vulnerability.Title, "FlashArray") {
		t.Errorf("标题 = %q，期望回退到 ADP 标题", rec.Vulnerability.Title)
	}
}

// TestParse_DescriptionIsPlainText 验证描述取 lang=="en" 的纯文本，
// supportingMedia 里的 HTML 不作为描述正文。
func TestParse_DescriptionIsPlainText(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-12345.json"), "CVE-2024-12345")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	want := "The English plain text description of this vulnerability."
	if rec.Vulnerability.Description != want {
		t.Errorf("描述 = %q，期望 %q", rec.Vulnerability.Description, want)
	}
	if strings.Contains(rec.Vulnerability.Description, "<") {
		t.Errorf("描述里混进了 HTML：%q", rec.Vulnerability.Description)
	}
}

// TestParse_PrefersEnglishDescription 验证多语言描述时取英文那条。
func TestParse_PrefersEnglishDescription(t *testing.T) {
	rec, err := cverec.Parse(loadFixture(t, "cve-2024-0001.json"), "CVE-2024-0001")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if !strings.HasPrefix(rec.Vulnerability.Description, "A vulnerability in Example product") {
		t.Errorf("描述 = %q，期望英文描述", rec.Vulnerability.Description)
	}
	if rec.Vulnerability.Severity != domain.SeverityCritical {
		t.Errorf("severity = %q，期望 critical", rec.Vulnerability.Severity)
	}
	if len(rec.Vulnerability.CWEIDs) != 1 || rec.Vulnerability.CWEIDs[0] != "CWE-787" {
		t.Errorf("CWEIDs = %v，期望 [CWE-787]", rec.Vulnerability.CWEIDs)
	}
	if len(rec.Affected) != 1 {
		t.Fatalf("受影响行数 = %d，期望 1", len(rec.Affected))
	}
	if rec.Affected[0].VersionExact != "1.0.0" {
		t.Errorf("version_exact = %q，期望 1.0.0", rec.Affected[0].VersionExact)
	}
}

// TestParse_ProductFallsBackToPackageName 验证 product 缺失时用 packageName 兜底。
//
// 上游真实形态（CVE-2026-89059，Red Hat 风格）：affected[] 条目只给
// vendor + packageName，没有 product；此前会把产品名解析成空串，
// 落库后得到没有产品名的受影响行，检索永远查不到。
func TestParse_ProductFallsBackToPackageName(t *testing.T) {
	raw := []byte(`{
      "dataType": "CVE_RECORD",
      "dataVersion": "5.0",
      "cveMetadata": {"cveId": "CVE-2026-89059", "state": "PUBLISHED"},
      "containers": {"cna": {
        "affected": [{
          "vendor": "Red Hat",
          "packageName": "RESTEasy",
          "collectionURL": "https://github.com/resteasy/resteasy",
          "versions": [{"status": "affected", "version": "0", "lessThan": "6.2.19.Final", "versionType": "maven"}]
        }]
      }}
    }`)
	rec, err := cverec.Parse(raw, "CVE-2026-89059")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 1 {
		t.Fatalf("受影响行数 = %d，期望 1", len(rec.Affected))
	}
	row := rec.Affected[0]
	if row.Product != domain.NormalizeProduct("RESTEasy") {
		t.Errorf("product = %q，期望用 packageName 兜底为 %q", row.Product, domain.NormalizeProduct("RESTEasy"))
	}
	if row.ProductDisplay != "RESTEasy" {
		t.Errorf("product_display = %q，期望保留原文 \"RESTEasy\"", row.ProductDisplay)
	}
	if row.Vendor != domain.NormalizeVendor("Red Hat") {
		t.Errorf("vendor = %q，期望归一化值", row.Vendor)
	}
}

// TestParse_NoProductNoPackageNameSkipped 验证产品名与包名都缺失时不出行。
func TestParse_NoProductNoPackageNameSkipped(t *testing.T) {
	raw := []byte(`{
      "dataType": "CVE_RECORD",
      "dataVersion": "5.0",
      "cveMetadata": {"cveId": "CVE-2026-80001", "state": "PUBLISHED"},
      "containers": {"cna": {
        "affected": [{
          "vendor": "Some Vendor",
          "versions": [{"status": "affected", "version": "1.0"}]
        }]
      }}
    }`)
	rec, err := cverec.Parse(raw, "CVE-2026-80001")
	if err != nil {
		t.Fatalf("解析记录失败：%v", err)
	}
	if len(rec.Affected) != 0 {
		t.Fatalf("受影响行数 = %d，期望 0（没有产品名无法被检索）", len(rec.Affected))
	}
}
