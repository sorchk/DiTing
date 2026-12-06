// Package avd 实现 AVD（阿里云漏洞库）数据源的适配器。
//
// 数据形态（2026-12-06 实测 https://avd.aliyun.com/）：
//   - 站点有两个可分页的列表：
//     /nvd/list   —— 每行以 **CVE 编号** 开头（链接仍指向 /detail?id=AVD-YYYY-NNNNN），
//     站点统计约 43.8 万条 / 14596 页；
//     /nonvd/list —— 每行以 **AVD 编号** 开头，没有 CVE 编号，站点统计约 9.2 万条 / 3075 页。
//     两个列表相加就是站点公开的全量漏洞。
//   - 每页 30 行，按披露时间倒序，最新数据永远在第 1 页。
//   - 详情页是 `/detail?id=AVD-YYYY-NNNNN`，链接就在列表行里。
//
// 风控（2026-12-06 实测）：
//   - 除首页外，列表页与详情页都挂阿里云风控：未签名的请求拿到的是一段混淆 JS
//     挑战页（26KB），而不是真实内容；挑战脚本算出一个查询参数
//     （avd.aliyun.com 上是 timestamp__1384）附在 URL 上，服务端才放行。
//   - 该签名算法已用纯 Go 复刻（同目录 waf 包），本适配器每个请求现算签名，
//     不依赖浏览器、不依赖 Cookie。
//
// 抓取策略：
//   - 按页滚动抓取，游标记录「当前列表 + 当前页码」，窗口循环由 ETL 管线驱动
//     （Batch.Next.Extra["more"]，见 internal/etl/pipeline.go）。
//   - 一轮同步抓满 MaxPagesPerRun 页就收工（游标里记着抓到哪里），
//     下次同步接着上次的位置继续；两个列表轮流抓，轮完一圈从头再来，
//     因此"最新数据在第 1 页"这个特性保证了新漏洞每轮都会被覆盖到。
//
// 为什么只取列表页字段（设计文档 §10「AVD（P2/M3）」一行）：
//   - 该源定位是「可选补充源」，默认关闭；列表页已经带齐
//     （编号、标题、CWE、披露时间、CVSS 评分、关联 CVE），抓详情页会把请求量
//     放大一个数量级，对一个默认关闭的可选源不划算。
//
// 为什么失败静默跳过：
//   - 设计文档明确要求「默认关闭；失败静默跳过」。因此抓取或解析失败时
//     本适配器返回空批次而不是错误——不让一个可选源拖垮整轮同步。
//   - 但「静默」不等于「不可见」：失败原因会写进游标 Extra（sync_state.cursor），
//     运维在状态页上能看到「上次没抓到是为什么」；整轮一条都没抓到时还会写进
//     Extra[etl.ExtraKeyErrors]，让这次同步在状态页上显示为失败。
//
// 页面结构变化的风险（已知取舍）：
//   - 解析用正则按「表头 → 行 → 单元格」取字段，不引入 HTML DOM 解析依赖
//     （本仓库依赖极少是既定原则）。页面改版时解析会失败，
//     表现为「抓到 0 条 + 游标里写了原因」，不会污染已有数据。
package avd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/avd/waf"
)

// SourceName 是来源标识。
const SourceName = "avd"

// DefaultBaseURL 是 AVD 站点地址。
const DefaultBaseURL = "https://avd.aliyun.com"

// 列表页路径。
const (
	// listPathNVD 是带 CVE 编号的列表页。
	listPathNVD = "/nvd/list"
	// listPathNonNVD 是不带 CVE 编号的列表页。
	listPathNonNVD = "/nonvd/list"
)

const (
	// defaultUserAgent 是缺省 User-Agent。
	defaultUserAgent = "DiTing-ETL/1.0 (+local)"
	// defaultTimeout 是单次 HTTP 请求超时。
	defaultTimeout = 30 * time.Second
	// maxPageBytes 限制单页 HTML 大小（正常 60KB 左右，留足余量）。
	maxPageBytes = 8 << 20
	// defaultPagesPerWindow 是一个窗口抓几页（一个窗口 = 管线的一次 Fetch 调用）。
	//
	// 50 页 ≈ 1500 条，与 NVD 适配器「一个窗口 2000 条」的量级接近。
	defaultPagesPerWindow = 50
	// defaultMaxPagesPerRun 是一轮同步最多抓几页（30000 条）。
	//
	// 站点的两个列表合计约 1.8 万页，一轮抓不完是正常的：
	// 游标记着位置，下次同步接着抓，轮完一圈重新从最新页开始。
	defaultMaxPagesPerRun = 2000
	// defaultRequestDelay 是相邻两次请求之间的间隔（对公开站点友好一点）。
	defaultRequestDelay = 300 * time.Millisecond
	// maxConsecutiveErrors 是连续失败多少页后放弃本轮（避免在坏页上空转）。
	maxConsecutiveErrors = 5
)

// 游标 Extra 键名。
const (
	// extraNote 记录本次抓取的说明（尤其是失败原因）。
	extraNote = "avd_note"
	// extraLastID 记录本次抓到的最后一个 AVD 编号，用于人工排查续传位置。
	extraLastID = "avd_last_id"
	// extraList 记录当前抓的是哪个列表（nvd / nonvd）。
	extraList = "avd_list"
	// extraPage 记录当前页码（1 起）。
	extraPage = "avd_page"
	// extraPagesDone 记录本轮已抓页数（用来给一轮同步封顶）。
	extraPagesDone = "avd_pages_done"
	// extraRound 记录已经完整轮过几圈。
	extraRound = "avd_round"
	// extraTotalPrefix 是各列表总页数的键前缀（avd_total_nvd / avd_total_nonvd）。
	extraTotalPrefix = "avd_total_"
)

// listSpec 描述一个可分页的列表页。
type listSpec struct {
	// Key 是列表标识（写进游标，便于人工排查）。
	Key string
	// Path 是列表页路径。
	Path string
}

// defaultLists 是默认抓取的两个列表。
//
// nvd/list 与 nonvd/list 是 AVD 的两块数据：前者每行以 CVE 编号开头，
// 后者没有 CVE 编号（标题里常带「重复咨询：… CVE-2026-xxxxxx」）。
func defaultLists() []listSpec {
	return []listSpec{
		{Key: "nvd", Path: listPathNVD},
		{Key: "nonvd", Path: listPathNonNVD},
	}
}

// Adapter 是 AVD 适配器。
type Adapter struct {
	// BaseURL 是站点地址（不带结尾斜杠）。
	BaseURL string
	// HTTP 是抓取用的客户端（可注入代理与超时）。
	HTTP *http.Client
	// UserAgent 是请求 UA。
	UserAgent string
	// Lists 是要抓的列表（按顺序轮流抓）。
	Lists []listSpec
	// PagesPerWindow 是一个窗口抓几页。
	PagesPerWindow int
	// MaxPagesPerRun 是一轮同步最多抓几页。
	MaxPagesPerRun int
	// RequestDelay 是相邻请求之间的间隔（<=0 表示不等）。
	RequestDelay time.Duration
	// now 是取当前时间的函数（测试可注入固定时间）。
	now func() time.Time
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
		BaseURL:        strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTP:           httpClient,
		UserAgent:      userAgent,
		Lists:          defaultLists(),
		PagesPerWindow: defaultPagesPerWindow,
		MaxPagesPerRun: defaultMaxPagesPerRun,
		RequestDelay:   defaultRequestDelay,
		now:            time.Now,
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

// listURL 拼出某列表某页的地址（未签名）。
func (a *Adapter) listURL(spec listSpec, page int) string {
	path := spec.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	raw := a.BaseURL + path
	if page > 1 {
		raw += "?page=" + strconv.Itoa(page)
	}
	return raw
}

// Fetch 抓取一批记录（一个窗口 = 若干页）。
//
// 失败（网络错误、非 200、风控挑战页、页面结构变化导致一条都解析不出来）都返回
// 已抓到的记录而不返回错误——AVD 是默认关闭的可选源，不该让它的故障影响整轮同步。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	next := etl.Cursor{Extra: map[string]string{}}
	st := a.loadState(cur)
	lists := a.lists()

	var (
		records []domain.SourceRecord
		errs    []string
		pages   int
		// fullRound 表示这一轮把每个列表都抓完了一遍。
		fullRound bool
	)

	for pages < a.pagesPerWindow() && st.PagesDone < a.maxPagesPerRun() {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err.Error())
			break
		}
		if pages > 0 && a.RequestDelay > 0 {
			select {
			case <-ctx.Done():
				errs = append(errs, ctx.Err().Error())
			case <-time.After(a.RequestDelay):
			}
			if len(errs) > 0 {
				break
			}
		}

		spec := lists[st.ListIndex]
		parsed, err := a.fetchListPage(ctx, spec, st.Page)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s 第 %d 页：%v", spec.Key, st.Page, err))
			st.Page++
			st.PagesDone++
			pages++
			if len(errs) >= maxConsecutiveErrors {
				break
			}
			continue
		}
		if parsed.TotalPages > 0 {
			st.Totals[spec.Key] = parsed.TotalPages
		}
		if len(parsed.Records) == 0 {
			errs = append(errs, fmt.Sprintf("%s 第 %d 页没有可解析的漏洞行（页面结构可能已变化）", spec.Key, st.Page))
		}
		records = append(records, parsed.Records...)

		st.Page++
		st.PagesDone++
		pages++

		// 当前列表抓完了 → 切到下一个列表从头开始；
		// 最后一个列表也抓完 = 这一轮（每个列表各一遍）跑完，收工等下次同步。
		if total := st.Totals[spec.Key]; total > 0 && st.Page > total {
			if st.ListIndex+1 < len(lists) {
				st.ListIndex++
				st.Page = 1
			} else {
				st.ListIndex = 0
				st.Page = 1
				st.Round++
				fullRound = true
			}
		}
		if fullRound {
			break
		}
	}

	// 本轮预算用完 → 收工，下次同步接着上次的页码继续。
	// 跑完一整轮也一样收工：一次同步把站点从头到尾爬一遍就够了，
	// 剩下的新漏洞等下一次同步（站点按披露时间倒序，新漏洞排在最前面）再补。
	more := pages > 0 && !fullRound && st.PagesDone < a.maxPagesPerRun() && len(errs) < maxConsecutiveErrors
	if more {
		next.Extra[etl.ExtraKeyMore] = "true"
	} else {
		st.PagesDone = 0
	}

	a.saveState(next, st)

	note := fmt.Sprintf("列表 %s，本次 %d 页 / %d 条（累计第 %d 轮）", lists[st.ListIndex].Key, pages, len(records), st.Round)
	if fullRound {
		note = fmt.Sprintf("本轮 %d 个列表已全部抓完，本次 %d 页 / %d 条（累计第 %d 轮）",
			len(lists), pages, len(records), st.Round)
	}
	if len(errs) > 0 {
		note += "；失败：" + strings.Join(errs, "；")
	}
	next.Extra[extraNote] = note
	if len(records) > 0 {
		next.Extra[extraLastID] = records[len(records)-1].SourceID
	}
	// 一条都没抓到时把原因升级成"部分失败"标记：状态页会显示这次同步失败。
	// 抓到一部分时只写进 note（可选源不该因为个别坏页就整轮判失败）。
	if len(records) == 0 && len(errs) > 0 {
		next.Extra[etl.ExtraKeyErrors] = strings.Join(errs, "；")
	}

	return etl.Batch{Records: records, Next: next}, nil
}

// fetchListPage 取回一页列表并解析。
//
// 风控挑战页会重试一次（重新算签名）；连续两次都拿到挑战页才算失败。
func (a *Adapter) fetchListPage(ctx context.Context, spec listSpec, page int) (listPage, error) {
	raw := a.listURL(spec, page)
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		signed, err := waf.Sign(raw, a.currentTime())
		if err != nil {
			return listPage{}, fmt.Errorf("生成风控签名失败：%w", err)
		}
		body, err := a.get(ctx, signed)
		if err != nil {
			lastErr = err
			continue
		}
		if isChallengePage(body) {
			lastErr = errors.New("拿到风控挑战页（签名未生效）")
			continue
		}
		parsed, err := parseListPage(body, a.BaseURL)
		if err != nil {
			return listPage{}, err
		}
		parsed.Page = page
		return parsed, nil
	}
	return listPage{}, lastErr
}

// get 发一次 GET 请求并读回响应体。
func (a *Adapter) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败：%w", err)
	}
	req.Header.Set("User-Agent", a.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")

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

// crawlState 是 AVD 的抓取进度（存在游标 Extra 里）。
type crawlState struct {
	// ListIndex 是当前列表在 Lists 里的下标。
	ListIndex int
	// Page 是当前页码（1 起）。
	Page int
	// PagesDone 是本轮已抓页数（一轮同步封顶用）。
	PagesDone int
	// Round 是已经完整轮过几圈。
	Round int
	// Totals 是各列表的总页数（从页面底部读到的）。
	Totals map[string]int
}

// loadState 从游标里读回抓取进度。
func (a *Adapter) loadState(cur etl.Cursor) crawlState {
	st := crawlState{Page: 1, Totals: map[string]int{}}
	if cur.Extra == nil {
		return st
	}
	lists := a.lists()
	if key := strings.TrimSpace(cur.Extra[extraList]); key != "" {
		for i, spec := range lists {
			if spec.Key == key {
				st.ListIndex = i
			}
		}
	}
	if v, err := strconv.Atoi(strings.TrimSpace(cur.Extra[extraPage])); err == nil && v > 0 {
		st.Page = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(cur.Extra[extraPagesDone])); err == nil && v > 0 {
		st.PagesDone = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(cur.Extra[extraRound])); err == nil && v > 0 {
		st.Round = v
	}
	for _, spec := range lists {
		if v, err := strconv.Atoi(strings.TrimSpace(cur.Extra[extraTotalPrefix+spec.Key])); err == nil && v > 0 {
			st.Totals[spec.Key] = v
		}
	}
	return st
}

// saveState 把抓取进度写进下一轮游标。
func (a *Adapter) saveState(next etl.Cursor, st crawlState) {
	lists := a.lists()
	if st.ListIndex < 0 || st.ListIndex >= len(lists) {
		st.ListIndex = 0
	}
	spec := lists[st.ListIndex]
	next.Extra[extraList] = spec.Key
	next.Extra[extraPage] = strconv.Itoa(st.Page)
	next.Extra[extraPagesDone] = strconv.Itoa(st.PagesDone)
	next.Extra[extraRound] = strconv.Itoa(st.Round)
	for _, s := range lists {
		if total := st.Totals[s.Key]; total > 0 {
			next.Extra[extraTotalPrefix+s.Key] = strconv.Itoa(total)
		}
	}
}

// lists 返回要抓的列表（缺省时用默认两个）。
func (a *Adapter) lists() []listSpec {
	if len(a.Lists) == 0 {
		return defaultLists()
	}
	return a.Lists
}

// pagesPerWindow 返回一个窗口抓几页。
func (a *Adapter) pagesPerWindow() int {
	if a.PagesPerWindow <= 0 {
		return defaultPagesPerWindow
	}
	return a.PagesPerWindow
}

// maxPagesPerRun 返回一轮同步最多抓几页。
func (a *Adapter) maxPagesPerRun() int {
	if a.MaxPagesPerRun <= 0 {
		return defaultMaxPagesPerRun
	}
	return a.MaxPagesPerRun
}

// currentTime 返回当前时间（测试可注入固定时间）。
func (a *Adapter) currentTime() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}
