package avd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diting/diting/internal/etl"
)

// samplePage 是按 2026-12-06 实测结构构造的列表页片段（首页表格，无表头）。
const samplePage = `<!doctype html>
<html><body><table>
<tbody>
<tr>
  <td nowrap="nowrap">
    <a href="/detail?id=AVD-2026-104935" target="_blank">
      AVD-2026-104935
    </a></td>
  <td>Ivanti Connect Secure 请求头权限绕过漏洞（CVE-2026-104935）</td>
  <td nowrap="nowrap">
    <button type="button" class="btn btn-outline-secondary btn-sm" title="使用欺骗进行的认证绕过">
      CWE-290
    </button>
  </td>
  <td nowrap="nowrap">
    2026-10-14
  </td>
  <td nowrap="nowrap">
    <button type="button" class="btn btn-outline-info btn-sm" title="CVE-2026-104935">CVE</button>
  </td>
</tr>
<tr>
  <td nowrap="nowrap">
    <a href="/detail?id=AVD-2026-97229" target="_blank">
      AVD-2026-97229
    </a></td>
  <td>GitLab CI配置正则编译远程代码执行漏洞</td>
  <td nowrap="nowrap">
    <button type="button" title="整数溢出或越界折返">CWE-190</button>
  </td>
  <td nowrap="nowrap">
    2026-10-13
  </td>
  <td nowrap="nowrap">
    <button type="button" title="暂无可利用代码">PoC</button>
  </td>
</tr>
</tbody></table></body></html>`

// nvdSamplePage 是 /nvd/list 的实测结构：有表头，编号列就是 CVE 编号，末列是 CVSS 评分。
const nvdSamplePage = `<!doctype html>
<html><body>
<table>
<thead><tr>
  <th>CVE编号</th><th>漏洞名称</th><th>漏洞类型</th><th>披露时间</th><th>CVSS评分</th>
</tr></thead>
<tbody>
<tr>
  <td nowrap="nowrap"><a href="/detail?id=AVD-2026-1963026" target="_blank">CVE-2026-145613</a></td>
  <td>Microsoft Windows 权限提升漏洞</td>
  <td nowrap="nowrap"><button type="button" title="权限提升">CWE-269</button></td>
  <td nowrap="nowrap">2026-11-11</td>
  <td nowrap="nowrap">7.8</td>
</tr>
</tbody></table>
<div class="pagination"><span class="text-muted">第 2 页 / 14596 页 • 总计 437,764 条记录</span></div>
</body></html>`

func TestFetchParsesRows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(samplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("应解析出 2 条记录，实际 %d 条", len(batch.Records))
	}

	first := batch.Records[0]
	if first.Source != SourceName || first.SourceID != "AVD-2026-104935" {
		t.Fatalf("来源标识不对：%s / %s", first.Source, first.SourceID)
	}
	if first.Vulnerability.PrimaryID != "CVE-2026-104935" {
		t.Fatalf("关联 CVE 应作为主编号，实际 %q", first.Vulnerability.PrimaryID)
	}
	if first.Vulnerability.Title != "Ivanti Connect Secure 请求头权限绕过漏洞（CVE-2026-104935）" {
		t.Fatalf("标题解析不对：%q", first.Vulnerability.Title)
	}
	if len(first.Vulnerability.CWEIDs) != 1 || first.Vulnerability.CWEIDs[0] != "CWE-290" {
		t.Fatalf("CWE 解析不对：%v", first.Vulnerability.CWEIDs)
	}
	if first.Vulnerability.PublishedAt == nil {
		t.Fatal("发布时间不应为空")
	}
	if got := first.Vulnerability.PublishedAt.Format("2006-01-02"); got != "2026-10-14" {
		t.Fatalf("发布时间不对：%s", got)
	}
	if len(first.Vulnerability.RefURLs) != 1 || !strings.HasSuffix(first.Vulnerability.RefURLs[0], "/detail?id=AVD-2026-104935") {
		t.Fatalf("参考链接不对：%v", first.Vulnerability.RefURLs)
	}
	if len(first.Raw) == 0 {
		t.Fatal("原始记录不应为空")
	}

	// 没有关联 CVE 的行：主编号回退到 AVD 编号（C1 回退链）。
	second := batch.Records[1]
	if second.Vulnerability.PrimaryID != "AVD-2026-97229" {
		t.Fatalf("无 CVE 时应回退到 AVD 编号，实际 %q", second.Vulnerability.PrimaryID)
	}
}

func TestFetchDeduplicatesIDs(t *testing.T) {
	page := samplePage + samplePage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("重复行应被去重，实际 %d 条", len(batch.Records))
	}
}

// TestFetchFollowsPagination 验证按页推进：游标里记着下一页码，并给出 more 标记。
func TestFetchFollowsPagination(t *testing.T) {
	var gotPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		_, _ = w.Write([]byte(nvdSamplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 2
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("应抓到 2 页 2 条，实际 %d 条", len(batch.Records))
	}
	if batch.Next.Extra[extraPage] != "3" {
		t.Fatalf("游标应记着下一页码 3，实际 %q", batch.Next.Extra[extraPage])
	}
	if batch.Next.Extra[etl.ExtraKeyMore] != "true" {
		t.Fatalf("还有后续窗口时应写 more 标记，实际 %q", batch.Next.Extra[etl.ExtraKeyMore])
	}
	if batch.Next.Extra[extraList] != "nvd" {
		t.Fatalf("应从 nvd 列表开始，实际 %q", batch.Next.Extra[extraList])
	}
	// 第 1 页不带 page 参数，第 2 页带 page=2。
	if len(gotPaths) != 2 {
		t.Fatalf("应请求 2 次，实际 %d 次", len(gotPaths))
	}
	if !strings.HasSuffix(gotPaths[0], "/nvd/list") {
		t.Fatalf("第 1 次请求路径不对：%s", gotPaths[0])
	}
}

// TestFetchParsesNVDList 验证 nvd/list 的表头解析：CVE 编号列 + CVSS 评分列。
func TestFetchParsesNVDList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(nvdSamplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("应解析出 1 条记录，实际 %d 条", len(batch.Records))
	}
	rec := batch.Records[0]
	if rec.SourceID != "AVD-2026-1963026" {
		t.Fatalf("来源编号应是 AVD 编号，实际 %q", rec.SourceID)
	}
	if rec.Vulnerability.PrimaryID != "CVE-2026-145613" {
		t.Fatalf("主编号应是 CVE 编号，实际 %q", rec.Vulnerability.PrimaryID)
	}
	if rec.Vulnerability.CVSSv3Score == nil || *rec.Vulnerability.CVSSv3Score != 7.8 {
		t.Fatalf("CVSS 评分解析不对：%v", rec.Vulnerability.CVSSv3Score)
	}
	if rec.Vulnerability.Severity != "high" {
		t.Fatalf("危险等级解析不对：%q", rec.Vulnerability.Severity)
	}
	if len(rec.Vulnerability.CWEIDs) != 1 || rec.Vulnerability.CWEIDs[0] != "CWE-269" {
		t.Fatalf("CWE 解析不对：%v", rec.Vulnerability.CWEIDs)
	}
	// 总页数应被读进游标，供「抓完换列表」判断用。
	if batch.Next.Extra[extraTotalPrefix+"nvd"] != "14596" {
		t.Fatalf("总页数应记进游标，实际 %q", batch.Next.Extra[extraTotalPrefix+"nvd"])
	}
}

// TestFetchSwitchesListWhenDone 验证当前列表抓完后切到下一个列表。
func TestFetchSwitchesListWhenDone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(nvdSamplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	// 从第 14596 页继续 → 抓完这一页就该切到 nonvd。
	batch, err := a.Fetch(context.Background(), etl.Cursor{Extra: map[string]string{
		extraList: "nvd",
		extraPage: "14596",
	}})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if batch.Next.Extra[extraList] != "nonvd" {
		t.Fatalf("nvd 抓完应切到 nonvd，实际 %q", batch.Next.Extra[extraList])
	}
	if batch.Next.Extra[extraPage] != "1" {
		t.Fatalf("切换列表后应从第 1 页开始，实际 %q", batch.Next.Extra[extraPage])
	}
	// 换列表不算跑完一轮（轮 = 每个列表各抓一遍）。
	if batch.Next.Extra[extraRound] != "0" {
		t.Fatalf("换列表时轮数不该变，实际 %q", batch.Next.Extra[extraRound])
	}
	if batch.Next.Extra[etl.ExtraKeyMore] != "true" {
		t.Fatalf("还有下一个列表要抓，应标记 more，实际 %q", batch.Next.Extra[etl.ExtraKeyMore])
	}
}

// TestFetchStopsAfterFullRound 断言把所有列表各抓一遍后收工：
// 不再继续往下爬（否则一次同步会把站点反复爬好几遍），等下次同步再开新一轮。
func TestFetchStopsAfterFullRound(t *testing.T) {
	// 只有一页的列表：抓完这页就等于跑完一轮。
	const onePage = `<!doctype html><html><body><table><tbody>
<tr>
  <td nowrap="nowrap"><a href="/detail?id=AVD-2026-1" target="_blank">AVD-2026-1</a></td>
  <td>某漏洞</td>
</tr>
</tbody></table>
<div class="pagination"><span class="text-muted">第 1 页 / 1 页 • 总计 1 条记录</span></div>
</body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(onePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.Lists = []listSpec{{Key: "nvd", Path: listPathNVD}}
	a.PagesPerWindow = 10

	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if batch.Next.Extra[extraRound] != "1" {
		t.Fatalf("跑完一轮后轮数应为 1，实际 %q", batch.Next.Extra[extraRound])
	}
	if _, ok := batch.Next.Extra[etl.ExtraKeyMore]; ok {
		t.Fatalf("跑完一轮后不该再标记 more，实际 %q", batch.Next.Extra[etl.ExtraKeyMore])
	}
	// 下一轮从头开始。
	if batch.Next.Extra[extraList] != "nvd" || batch.Next.Extra[extraPage] != "1" {
		t.Fatalf("下一轮应从第一个列表第 1 页开始，实际 %q / %q",
			batch.Next.Extra[extraList], batch.Next.Extra[extraPage])
	}
}

func TestFetchSilentlySkipsOnHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("可选源失败不应冒泡：%v", err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("失败时不应有记录，实际 %d 条", len(batch.Records))
	}
	// 静默不等于不可见：原因要留在游标里。
	note := batch.Next.Extra[extraNote]
	if !strings.Contains(note, "失败") {
		t.Fatalf("游标里应记录失败原因，实际 %q", note)
	}
	if batch.Next.Extra[etl.ExtraKeyErrors] == "" {
		t.Fatal("一条都没抓到时应写 ExtraKeyErrors，状态页要能看到失败")
	}
}

func TestFetchSilentlySkipsWhenPageHasNoRows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div>反爬挑战页</div></body></html>`))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("可选源失败不应冒泡：%v", err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("结构变化时不应有记录，实际 %d 条", len(batch.Records))
	}
	if note := batch.Next.Extra[extraNote]; !strings.Contains(note, "结构") {
		t.Fatalf("游标里应说明结构变化，实际 %q", note)
	}
}

// TestFetchRetriesOnChallengePage 验证拿到风控挑战页时会重试（重新算签名）。
func TestFetchRetriesOnChallengePage(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write([]byte(`<html><body><script>var GH=['x'];</script></body></html>`))
			return
		}
		_, _ = w.Write([]byte(samplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("重试后应解析出 2 条，实际 %d 条", len(batch.Records))
	}
	if calls != 2 {
		t.Fatalf("应重试一次，共 2 次请求，实际 %d 次", calls)
	}
}

func TestParseListPageIgnoresNonVulnRows(t *testing.T) {
	page := `<html><body><table>
<tr><td>表头</td><td>标题</td><td>CWE</td><td>日期</td><td>标签</td></tr>
</table></body></html>`
	parsed, err := parseListPage([]byte(page), "https://avd.aliyun.com")
	if err != nil {
		t.Fatalf("不应报错：%v", err)
	}
	if len(parsed.Records) != 0 {
		t.Fatalf("没有漏洞链接的行应被忽略，实际 %d 条", len(parsed.Records))
	}
}

func TestTextOfStripsTagsAndEntities(t *testing.T) {
	got := textOf([]byte(`<td>  A &amp; B&nbsp;C </td>`))
	if got != "A & B C" {
		t.Fatalf("文本提取不对：%q", got)
	}
}

// TestListURLSkipsPageOne 验证第 1 页不带 page 参数（与站点自身链接一致）。
func TestListURLSkipsPageOne(t *testing.T) {
	a := New("", nil, "")
	if got := a.listURL(listSpec{Key: "nvd", Path: listPathNVD}, 1); got != "https://avd.aliyun.com/nvd/list" {
		t.Fatalf("第 1 页地址不对：%s", got)
	}
	if got := a.listURL(listSpec{Key: "nvd", Path: listPathNVD}, 7); got != "https://avd.aliyun.com/nvd/list?page=7" {
		t.Fatalf("第 7 页地址不对：%s", got)
	}
}

// TestFetchIgnoresCVEOnlyInLinkAndTooltip 锁定 CVE 兜底匹配的边界：
// 链接地址与提示气泡（title 属性）里出现的 CVE 不是这条漏洞的编号，
// 不能拿来当主编号——主编号错了会静默把两条不相干的漏洞并成一行。
func TestFetchIgnoresCVEOnlyInLinkAndTooltip(t *testing.T) {
	const page = `<!doctype html><html><body><table><tbody>
<tr>
  <td nowrap="nowrap"><a href="/detail?id=AVD-2026-555001" target="_blank">AVD-2026-555001</a></td>
  <td>某组件越界读取漏洞</td>
  <td nowrap="nowrap"><button type="button" title="参考 CVE-2024-99999">CWE-125</button></td>
  <td nowrap="nowrap">2026-10-13</td>
</tr>
</tbody></table></body></html>`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	a.PagesPerWindow = 1
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 1 {
		t.Fatalf("应解析出 1 条记录，实际 %d 条", len(batch.Records))
	}
	if got := batch.Records[0].Vulnerability.PrimaryID; got != "AVD-2026-555001" {
		t.Fatalf("提示气泡里的 CVE 不应成为主编号，实际 %q", got)
	}
}
