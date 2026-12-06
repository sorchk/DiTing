package avd

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/diting/diting/internal/etl"
)

// samplePage 是按 2026-12-06 实测结构构造的列表页片段。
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

func TestFetchParsesRows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(samplePage))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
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
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("Fetch 不应报错：%v", err)
	}
	if len(batch.Records) != 2 {
		t.Fatalf("重复行应被去重，实际 %d 条", len(batch.Records))
	}
}

func TestFetchSilentlySkipsOnHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
	batch, err := a.Fetch(context.Background(), etl.Cursor{})
	if err != nil {
		t.Fatalf("可选源失败不应冒泡：%v", err)
	}
	if len(batch.Records) != 0 {
		t.Fatalf("失败时不应有记录，实际 %d 条", len(batch.Records))
	}
	// 静默不等于不可见：原因要留在游标里。
	note := batch.Next.Extra[extraNote]
	if !strings.Contains(note, "抓取失败") {
		t.Fatalf("游标里应记录失败原因，实际 %q", note)
	}
}

func TestFetchSilentlySkipsWhenPageHasNoRows(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html><body><div>反爬挑战页</div></body></html>`))
	}))
	defer srv.Close()

	a := New(srv.URL, srv.Client(), "test-agent")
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

func TestParseListPageIgnoresNonVulnRows(t *testing.T) {
	page := `<html><body><table>
<tr><td>表头</td><td>标题</td><td>CWE</td><td>日期</td><td>标签</td></tr>
</table></body></html>`
	records, err := parseListPage([]byte(page), "https://avd.aliyun.com")
	if err != nil {
		t.Fatalf("不应报错：%v", err)
	}
	if len(records) != 0 {
		t.Fatalf("没有漏洞链接的行应被忽略，实际 %d 条", len(records))
	}
}

func TestTextOfStripsTagsAndEntities(t *testing.T) {
	got := textOf([]byte(`<td>  A &amp; B&nbsp;C </td>`))
	if got != "A & B C" {
		t.Fatalf("文本提取不对：%q", got)
	}
}
