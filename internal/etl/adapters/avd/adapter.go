// Package avd 实现 AVD（阿里云漏洞库）数据源的适配器。
//
// 数据形态（2026-12-06 实测 https://avd.aliyun.com/）：
//   - 首页是服务端渲染的 HTML 表格，每行一条漏洞，核心字段有五项：
//     AVD 编号、标题、CWE、发布日期、关联 CVE；
//   - 详情页是 `/detail?id=AVD-YYYY-NNNNN`，链接就在列表行里。
//
// 为什么只取列表页字段（设计文档 §10「AVD（P2/M3）」一行）：
//   - 该源定位是「可选补充源」，默认关闭；只取列表页核心字段已经够用
//     （编号、标题、CWE、时间、关联 CVE），不必去抓详情页；
//   - 抓详情页会把请求量放大一个数量级，对一个默认关闭的可选源不划算。
//
// 为什么失败静默跳过：
//   - 设计文档明确要求「默认关闭；失败静默跳过」。因此抓取或解析失败时
//     本适配器返回空批次而不是错误——不让一个可选源拖垮整轮同步。
//   - 但「静默」不等于「不可见」：失败原因会写进游标 Extra（sync_state.cursor），
//     运维在状态页上能看到「上次没抓到是为什么」。
//
// 页面结构变化的风险（已知取舍）：
//   - 解析用正则按「行 → 单元格」取字段，不引入 HTML DOM 解析依赖
//     （本仓库依赖极少是既定原则）。页面改版时解析会失败，
//     表现为「抓到 0 条 + 游标里写了原因」，不会污染已有数据。
package avd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

// SourceName 是来源标识。
const SourceName = "avd"

// DefaultBaseURL 是 AVD 站点地址。
const DefaultBaseURL = "https://avd.aliyun.com"

// DefaultListPath 是列表页路径（首页即最新漏洞列表）。
const DefaultListPath = "/"

// defaultUserAgent 是缺省 User-Agent。
const defaultUserAgent = "DiTing-ETL/1.0 (+local)"

// defaultTimeout 是单次 HTTP 请求超时。
const defaultTimeout = 30 * time.Second

// maxPageBytes 限制单页 HTML 大小（正常 60KB 左右，留足余量）。
const maxPageBytes = 8 << 20

// 游标 Extra 键名。
const (
	// extraNote 记录本次抓取的说明（尤其是失败原因）。
	extraNote = "avd_note"
	// extraLastID 记录本次抓到的最后一个 AVD 编号，用于人工排查续传位置。
	extraLastID = "avd_last_id"
)

// Adapter 是 AVD 适配器。
type Adapter struct {
	// BaseURL 是站点地址（不带结尾斜杠）。
	BaseURL string
	// ListPath 是列表页路径。
	ListPath string
	// HTTP 是抓取用的客户端（可注入代理与超时）。
	HTTP *http.Client
	// UserAgent 是请求 UA。
	UserAgent string
}

// New 构造适配器。baseURL 为空时用默认站点地址。
func New(baseURL string, httpClient *http.Client, userAgent string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = defaultUserAgent
	}
	return &Adapter{
		BaseURL:   strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		ListPath:  DefaultListPath,
		HTTP:      httpClient,
		UserAgent: userAgent,
	}
}

// Name 返回来源标识。
func (a *Adapter) Name() string { return SourceName }

// client 返回带超时的 HTTP 客户端（注入的客户端缺超时时会克隆补齐）。
func (a *Adapter) client() *http.Client {
	if a.HTTP == nil {
		return &http.Client{Timeout: defaultTimeout}
	}
	if a.HTTP.Timeout <= 0 {
		clone := *a.HTTP
		clone.Timeout = defaultTimeout
		return &clone
	}
	return a.HTTP
}

// listURL 拼出列表页地址。
func (a *Adapter) listURL() string {
	path := a.ListPath
	if path == "" {
		path = DefaultListPath
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return a.BaseURL + path
}

// Fetch 抓取一批列表页记录。
//
// 失败（网络错误、非 200、页面结构变化导致一条都解析不出来）都返回空批次，
// 不返回错误——AVD 是默认关闭的可选源，不该让它的故障影响整轮同步。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	next := etl.Cursor{Extra: map[string]string{}}

	page, err := a.fetchPage(ctx)
	if err != nil {
		next.Extra[extraNote] = "抓取失败：" + err.Error()
		return etl.Batch{Records: nil, Next: next}, nil
	}

	records, parseErr := parseListPage(page, a.BaseURL)
	if parseErr != nil {
		next.Extra[extraNote] = "解析失败：" + parseErr.Error()
		return etl.Batch{Records: nil, Next: next}, nil
	}
	if len(records) == 0 {
		// 页面能取到但一条都解析不出来：多半是页面结构变了。
		// 静默跳过，但把原因留下来。
		next.Extra[extraNote] = "页面里没有可解析的漏洞行（结构可能已变化）"
		return etl.Batch{Records: nil, Next: next}, nil
	}

	next.Extra[extraNote] = fmt.Sprintf("本次抓到 %d 条", len(records))
	next.Extra[extraLastID] = records[len(records)-1].SourceID
	return etl.Batch{Records: records, Next: next}, nil
}

// fetchPage 取回列表页 HTML。
func (a *Adapter) fetchPage(ctx context.Context) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.listURL(), nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败：%w", err)
	}
	req.Header.Set("User-Agent", a.UserAgent)
	req.Header.Set("Accept", "text/html")

	res, err := a.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败：%w", err)
	}
	defer func() { _ = res.Body.Close() }()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("站点返回状态 %d", res.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxPageBytes))
	if err != nil {
		return nil, fmt.Errorf("读取响应失败：%w", err)
	}
	return body, nil
}

// 列表行解析用的正则。
var (
	// rowPattern 匹配一个表格行。
	rowPattern = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	// cellPattern 匹配行内的一个单元格。
	cellPattern = regexp.MustCompile(`(?is)<td[^>]*>(.*?)</td>`)
	// linkPattern 匹配详情页链接（AVD 编号）。
	linkPattern = regexp.MustCompile(`/detail\?id=(AVD-\d{4}-\d+)`)
	// cvePattern 匹配 CVE 编号。
	cvePattern = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	// cwePattern 匹配 CWE 编号。
	cwePattern = regexp.MustCompile(`CWE-\d+`)
	// datePattern 匹配发布日期。
	datePattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	// tagPattern 匹配 HTML 标签（用于剥掉标签取纯文本）。
	tagPattern = regexp.MustCompile(`(?s)<[^>]*>`)
)

// parseListPage 解析列表页 HTML，返回归一化后的来源记录。
func parseListPage(page []byte, baseURL string) ([]domain.SourceRecord, error) {
	rows := rowPattern.FindAllSubmatch(page, -1)
	if len(rows) == 0 {
		return nil, nil
	}

	records := make([]domain.SourceRecord, 0, len(rows))
	seen := make(map[string]struct{}, len(rows))

	for _, row := range rows {
		cells := cellPattern.FindAllSubmatch(row[1], -1)
		if len(cells) < 2 {
			continue
		}

		link := linkPattern.FindSubmatch(row[1])
		if link == nil {
			continue
		}
		avdID := string(link[1])
		if _, dup := seen[avdID]; dup {
			// 列表页里同一条可能出现多次（首页与高危列表重叠），按编号去重。
			continue
		}
		seen[avdID] = struct{}{}

		rec := domain.SourceRecord{
			Source:   SourceName,
			SourceID: avdID,
		}

		// 第 1 个单元格是编号链接，第 2 个是标题。
		rec.Vulnerability.Title = textOf(cells[1][1])

		// 其余单元格依次是 CWE、日期、关联 CVE。
		publishedText := ""
		cveID := ""
		for _, cell := range cells[2:] {
			text := textOf(cell[1])
			if m := cwePattern.FindString(text); m != "" && len(rec.Vulnerability.CWEIDs) == 0 {
				rec.Vulnerability.CWEIDs = []string{m}
				rec.Vulnerability.VulnType = m
				continue
			}
			if m := datePattern.FindString(text); m != "" && rec.Vulnerability.PublishedAt == nil {
				if ts, err := time.Parse("2006-01-02", m); err == nil {
					rec.Vulnerability.PublishedAt = &ts
					publishedText = m
				}
				continue
			}
			if m := cvePattern.FindString(text); m != "" && cveID == "" {
				cveID = m
			}
		}
		// CVE 可能出现在标题里（「…漏洞（CVE-2026-104935）」），单元格没给时兜底取整行。
		if cveID == "" {
			if m := cvePattern.FindString(textOf(row[1])); m != "" {
				cveID = m
			}
		}
		if cveID != "" {
			rec.Vulnerability.PrimaryID = cveID
		}

		// 没有关联 CVE 时，AVD 编号本身就是全局唯一编号（C1 回退链）。
		if rec.Vulnerability.PrimaryID == "" {
			rec.Vulnerability.PrimaryID = avdID
		}
		rec.Vulnerability.PrimaryID = domain.NormalizePrimaryID(rec.Vulnerability.PrimaryID)
		rec.Vulnerability.Status = domain.StatusActive
		rec.Vulnerability.RefURLs = []string{baseURL + "/detail?id=" + avdID}

		raw, err := json.Marshal(map[string]any{
			"avd_id":     avdID,
			"title":      rec.Vulnerability.Title,
			"cve":        cveID,
			"cwe":        firstOrEmpty(rec.Vulnerability.CWEIDs),
			"published":  publishedText,
			"detail_url": baseURL + "/detail?id=" + avdID,
		})
		if err != nil {
			return nil, fmt.Errorf("序列化原始记录失败：%w", err)
		}
		rec.Raw = raw

		records = append(records, rec)
	}
	return records, nil
}

// textOf 剥掉 HTML 标签并压缩空白，得到纯文本。
func textOf(html []byte) string {
	text := tagPattern.ReplaceAllString(string(html), "")
	text = strings.ReplaceAll(text, "&nbsp;", " ")
	text = strings.ReplaceAll(text, "&amp;", "&")
	text = strings.ReplaceAll(text, "&lt;", "<")
	text = strings.ReplaceAll(text, "&gt;", ">")
	text = strings.ReplaceAll(text, "&quot;", "\"")
	text = strings.Join(strings.Fields(text), " ")
	return strings.TrimSpace(text)
}

// firstOrEmpty 返回切片首元素，空切片返回空串。
func firstOrEmpty(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}
