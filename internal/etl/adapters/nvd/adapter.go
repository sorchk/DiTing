// Package nvd 实现 NVD API 2.0（https://services.nvd.nist.gov/rest/json/cves/2.0）
// 的 ETL 适配器：分页抓取、时间窗切片、限速与退避、CPE 区间与 CVSS 兼容解析。
//
// 上游真实行为要点（2026-12-04 实测，详见计划文档附录 A.2）：
//
//   - 增量过滤的参数名是 lastModStartDate / lastModEndDate（形如
//     2026-11-01T00:00:00.000）。写成 lastModifiedStartDate / lastModifiedEndDate
//     会得到 HTTP 404 + 空 body + 响应头 message: Invalid parameter: …，
//     本适配器把这种 404 识别为**参数错误并返回错误**，绝不静默当成"无数据"。
//   - 单次查询的时间窗跨度上限 120 天：一次 Fetch 内部按 ≤120 天的窗口
//     逐窗推进，直到覆盖到当前时间；首次全量从最早年份（1999-01-01）起
//     逐窗回溯（单窗取不到全量），游标 Extra["next_start"] 记录下一个
//     窗口的起点，用于断点续传。
//   - 无 API Key 时官方限速 5 次/30 秒；本适配器默认限速，
//     并对 429/503 按 Retry-After 或指数退避重试。
//   - cpeMatch[] 的 vulnerable==false 与节点 negate==true 都要跳过；
//     affected[] 里的 "n/a" 占位必须跳过。
package nvd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

const (
	// DefaultBaseURL 是 NVD API 2.0 的基址。
	DefaultBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	// SourceName 是来源标识，同时是 sync_state / sync_runs 的分区键。
	SourceName = "nvd"

	// defaultUserAgent 是缺省 User-Agent（上游要求可识别的 UA）。
	defaultUserAgent = "DiTing-ETL/1.0 (+https://github.com/diting/diting)"
	// defaultTimeout 是缺省 HTTP 超时。
	defaultTimeout = 60 * time.Second
	// defaultResultsPerPage 是缺省分页大小（上游上限 2000）。
	defaultResultsPerPage = 2000
	// defaultRateLimit / defaultRateWindow 是缺省限速：
	// 无 API Key 时官方限速 5 次/30 秒。
	defaultRateLimit  = 5
	defaultRateWindow = 30 * time.Second
	// defaultMaxRetries 是 429/503/5xx 的最大重试次数。
	defaultMaxRetries = 5
	// defaultBackoff 是指数退避的基数。
	defaultBackoff = time.Second
	// maxWindow 是单次查询允许的最大时间窗跨度（上游上限 120 天）。
	maxWindow = 120 * 24 * time.Hour
	// windowSpan 是实际下发查询的窗口跨度：在 120 天上限内留 1 秒余量，
	// 避免上游按"整日"折算时把边界判成超限。
	windowSpan = maxWindow - time.Second
	// earliestDate 是全量回溯的起点（NVD 最早的 CVE 是 CVE-1999-0001）。
	earliestDate = "1999-01-01T00:00:00.000"
	// dateLayout 是上游接受的时间格式（毫秒精度、无时区）。
	dateLayout = "2006-01-02T15:04:05.000"
	// maxResponseBytes 限制单个响应体的读取上限。
	maxResponseBytes = 64 << 20
	// maxPages 是单个窗口内的最大页数（防御上游异常，避免死循环）。
	maxPages = 100000
)

const (
	// extraNextStart 是游标里"下一个窗口起点"的键名。
	extraNextStart = "next_start"
	// extraFailedIDs 是游标里"本轮解析失败的 CVE ID"的键名。
	extraFailedIDs = "failed_ids"
	// extraSkippedCount 是游标里"本轮跳过记录数"的键名。
	extraSkippedCount = "skipped_count"
)

// Adapter 是 NVD API 2.0 适配器。
type Adapter struct {
	// BaseURL 是 API 基址（测试可指向 httptest 服务器）。
	BaseURL string
	// HTTP 是 HTTP 客户端；为空或未设超时时由 client() 补齐。
	HTTP *http.Client
	// APIKey 是 NVD API Key；为空时不发送 apiKey 请求头。
	APIKey string
	// UserAgent 是请求 UA；为空时用 defaultUserAgent。
	UserAgent string
	// RateLimit 是限速窗口内允许的最大请求数（<=0 表示不限速）。
	RateLimit int
	// RateWindow 是限速窗口长度（<=0 表示不限速）。
	RateWindow time.Duration
	// MaxRetries 是 429/503/5xx 的最大重试次数。
	MaxRetries int
	// Backoff 是指数退避基数（Retry-After 缺失时使用）。
	Backoff time.Duration
	// ResultsPerPage 是分页大小（上限 2000）。
	ResultsPerPage int
	// MaxWindows 是单次 Fetch 最多推进的窗口数；<=0 表示不限（默认），
	// 即一直推进到当前时间。用于给批次规模封顶。
	MaxWindows int
	// MaxRecords 是单次 Fetch 最多返回的记录数；<=0 表示不限（默认）。
	// 触发上限时当前窗口已抓完，游标记录下一个窗口起点，不丢数据。
	MaxRecords int

	limiter *rateLimiter
}

// New 构造 NVD 适配器。
//
// httpClient 为 nil 时新建带默认超时的客户端；UA 为空时用默认 UA；
// apiKey 为空时不发送 apiKey 请求头。
func New(baseURL string, httpClient *http.Client, apiKey string, userAgent string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = defaultUserAgent
	}
	a := &Adapter{
		BaseURL:        strings.TrimRight(baseURL, "/"),
		HTTP:           httpClient,
		APIKey:         strings.TrimSpace(apiKey),
		UserAgent:      userAgent,
		RateLimit:      defaultRateLimit,
		RateWindow:     defaultRateWindow,
		MaxRetries:     defaultMaxRetries,
		Backoff:        defaultBackoff,
		ResultsPerPage: defaultResultsPerPage,
	}
	a.limiter = &rateLimiter{owner: a}
	return a
}

// Name 返回来源标识。
func (a *Adapter) Name() string { return SourceName }

// client 返回带超时的 HTTP 客户端（注入的客户端缺超时时会克隆补齐）。
func (a *Adapter) client() *http.Client {
	if a.HTTP == nil {
		return &http.Client{Timeout: defaultTimeout}
	}
	if a.HTTP.Timeout <= 0 {
		c := *a.HTTP
		c.Timeout = defaultTimeout
		return &c
	}
	return a.HTTP
}

// userAgent 返回实际使用的 UA。
func (a *Adapter) userAgent() string {
	if strings.TrimSpace(a.UserAgent) == "" {
		return defaultUserAgent
	}
	return a.UserAgent
}

// resultsPerPage 返回实际使用的分页大小。
func (a *Adapter) resultsPerPage() int {
	if a.ResultsPerPage <= 0 || a.ResultsPerPage > defaultResultsPerPage {
		return defaultResultsPerPage
	}
	return a.ResultsPerPage
}

// maxRetries 返回实际使用的最大重试次数。
func (a *Adapter) maxRetries() int {
	if a.MaxRetries < 0 {
		return 0
	}
	return a.MaxRetries
}

// backoff 返回第 attempt 次重试的退避时长（指数退避）。
func (a *Adapter) backoff(attempt int) time.Duration {
	base := a.Backoff
	if base <= 0 {
		base = defaultBackoff
	}
	d := base
	for i := 0; i < attempt && i < 10; i++ {
		d *= 2
	}
	return d
}

// Fetch 抓取一批 NVD 记录。
//
// 一次 Fetch 按 **≤120 天的窗口逐窗推进**：每个窗口把该窗口内的全部分页
// 取完后再进入下一个窗口，直到覆盖到当前时间（或触发 MaxWindows / MaxRecords 上限）。
//
// 窗口起点：
//   - 游标 Extra["next_start"]（上一窗的下一起点）优先；
//   - 否则用游标 LastModified（增量水位线，作为 lastModStartDate 的下界）；
//   - 都没有则从 earliestDate（1999-01-01）起全量回溯——单窗取不到全量，
//     由多个 ≤120 天的窗口拼接而成。
//
// 游标语义：
//   - LastModified 是增量水位线，只前进不后退；
//   - Extra["next_start"] 是下一个窗口的起点，覆盖到当前时间后为空串，
//     后续抓取退化为按 LastModified 的增量抓取；
//   - Extra["failed_ids"] / Extra["skipped_count"] 记录本轮解析失败的 CVE。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	start, err := a.windowStart(cur)
	if err != nil {
		return etl.Batch{}, err
	}
	now := time.Now().UTC()

	var (
		records   []domain.SourceRecord
		failedIDs []string
		skipped   int
		maxLM     = cur.LastModified
		nextStart string
	)

	for windows := 0; ; windows++ {
		if start.After(now) {
			// 游标指向未来，已经没有可抓取的数据。
			nextStart = ""
			break
		}

		end := start.Add(windowSpan)
		reachedNow := false
		if !end.Before(now) {
			end = now
			reachedNow = true
		}

		res, err := a.fetchWindow(ctx, start, end)
		if err != nil {
			return etl.Batch{}, err
		}
		records = append(records, res.records...)
		failedIDs = append(failedIDs, res.failedIDs...)
		skipped += res.skipped
		if res.maxLastModified.After(maxLM) {
			maxLM = res.maxLastModified
		}

		if reachedNow {
			// 已覆盖到当前时间：没有下一个窗口了。
			nextStart = ""
			break
		}

		// 下一个窗口从本窗终点开始（端点重叠，由入库层幂等去重），
		// 保证窗口之间没有时间缝隙，不会漏抓。
		start = end
		nextStart = end.UTC().Format(dateLayout)

		if a.MaxWindows > 0 && windows+1 >= a.MaxWindows {
			break
		}
		if a.MaxRecords > 0 && len(records) >= a.MaxRecords {
			break
		}
	}

	next := etl.Cursor{ETag: cur.ETag, Token: cur.Token, LastModified: maxLM}
	next.Extra = map[string]string{}
	for k, v := range cur.Extra {
		next.Extra[k] = v
	}
	next.Extra[extraNextStart] = nextStart
	next.Extra[extraSkippedCount] = strconv.Itoa(skipped)
	next.Extra[extraFailedIDs] = strings.Join(failedIDs, ",")

	return etl.Batch{Records: records, Next: next}, nil
}

// windowResult 是单个时间窗的抓取结果。
type windowResult struct {
	records         []domain.SourceRecord
	failedIDs       []string
	skipped         int
	maxLastModified time.Time
}

// fetchWindow 抓取一个时间窗（[start, end]）内的全部分页。
//
// 分页：startIndex 递增直到取满 totalResults 或上游返回空页。
// 单条记录解析失败只跳过该条并计入 failed_ids / skipped_count，不中断整页。
func (a *Adapter) fetchWindow(ctx context.Context, start, end time.Time) (windowResult, error) {
	var out windowResult

	startIndex := 0
	for page := 0; page < maxPages; page++ {
		q := url.Values{}
		q.Set("lastModStartDate", start.UTC().Format(dateLayout))
		q.Set("lastModEndDate", end.UTC().Format(dateLayout))
		q.Set("startIndex", strconv.Itoa(startIndex))
		q.Set("resultsPerPage", strconv.Itoa(a.resultsPerPage()))

		body, err := a.get(ctx, q)
		if err != nil {
			return windowResult{}, err
		}

		var resp nvdResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return windowResult{}, fmt.Errorf("解析 NVD 响应失败：%w", err)
		}

		for _, raw := range resp.Vulnerabilities {
			rec, err := parseCVERecord(raw)
			if err != nil {
				// 单条记录坏掉只跳过该条，不中断整页。
				out.skipped++
				id := bestEffortID(raw)
				if id == "" {
					id = "unknown"
				}
				out.failedIDs = append(out.failedIDs, id)
				continue
			}
			out.records = append(out.records, rec)
			if rec.Vulnerability.ModifiedAt != nil && rec.Vulnerability.ModifiedAt.After(out.maxLastModified) {
				out.maxLastModified = *rec.Vulnerability.ModifiedAt
			}
		}

		if len(resp.Vulnerabilities) == 0 {
			break
		}
		startIndex += len(resp.Vulnerabilities)
		if resp.TotalResults > 0 && startIndex >= resp.TotalResults {
			break
		}
	}

	return out, nil
}

// windowStart 解析本次查询窗口的起点。
func (a *Adapter) windowStart(cur etl.Cursor) (time.Time, error) {
	if v := strings.TrimSpace(cur.Extra[extraNextStart]); v != "" {
		t, ok := parseNVDTime(v)
		if !ok {
			return time.Time{}, fmt.Errorf("游标 next_start 时间格式非法：%q", v)
		}
		return t, nil
	}
	if !cur.LastModified.IsZero() {
		return cur.LastModified.UTC(), nil
	}
	t, ok := parseNVDTime(earliestDate)
	if !ok {
		return time.Time{}, fmt.Errorf("内置最早起始时间格式非法：%q", earliestDate)
	}
	return t, nil
}

// paramError 表示上游拒绝了请求参数。
//
// 典型场景：把增量参数名写成 lastModifiedStartDate / lastModifiedEndDate 时，
// 上游返回 404 + 空 body + 响应头 message: Invalid parameter: …。
// 这类响应必须报错，绝不能当成"无数据"静默结束。
type paramError struct {
	status int
	msg    string
}

func (e *paramError) Error() string {
	return fmt.Sprintf("NVD 参数错误（HTTP %d）：%s", e.status, e.msg)
}

// get 发起一次 GET 请求，按需重试（429/503/5xx）并做退避。
func (a *Adapter) get(ctx context.Context, q url.Values) ([]byte, error) {
	endpoint := a.BaseURL + "?" + q.Encode()
	var lastErr error

	for attempt := 0; attempt <= a.maxRetries(); attempt++ {
		if err := a.limiter.wait(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("构造 NVD 请求失败：%w", err)
		}
		req.Header.Set("User-Agent", a.userAgent())
		req.Header.Set("Accept", "application/json")
		if a.APIKey != "" {
			// NVD 的 API Key 通过 apiKey 请求头传递。
			req.Header.Set("apiKey", a.APIKey)
		}

		resp, err := a.client().Do(req)
		if err != nil {
			lastErr = fmt.Errorf("请求 NVD 失败：%w", err)
			if attempt == a.maxRetries() {
				break
			}
			if err := sleepCtx(ctx, a.backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}

		body, readErr := readBody(resp)
		if resp.StatusCode == http.StatusOK {
			if readErr != nil {
				return nil, fmt.Errorf("读取 NVD 响应失败：%w", readErr)
			}
			return body, nil
		}

		msg := strings.TrimSpace(resp.Header.Get("message"))
		if resp.StatusCode == http.StatusNotFound && strings.Contains(strings.ToLower(msg), "invalid parameter") {
			// 上游的参数错误：必须报错，不得静默当成"无数据"。
			return nil, &paramError{status: resp.StatusCode, msg: msg}
		}
		lastErr = fmt.Errorf("NVD 请求失败：HTTP %d %s", resp.StatusCode, msg)

		if !retryableStatus(resp.StatusCode) || attempt == a.maxRetries() {
			break
		}
		if err := sleepCtx(ctx, retryDelay(resp, a.backoff(attempt))); err != nil {
			return nil, err
		}
	}
	return nil, lastErr
}

// retryableStatus 判断该状态码是否值得退避重试。
func retryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	}
	return status >= 500
}

// retryDelay 计算重试前的等待时长：优先用 Retry-After，否则指数退避。
func retryDelay(resp *http.Response, fallback time.Duration) time.Duration {
	if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
		if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
		if t, err := http.ParseTime(ra); err == nil {
			if d := time.Until(t); d > 0 {
				return d
			}
			return 0
		}
	}
	return fallback
}

// readBody 读取响应体（带上限）。
func readBody(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	return io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
}

// sleepCtx 可被上下文取消的等待。
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// rateLimiter 是滑动窗口限速器（跨 Fetch 生效，避免整轮任务突破官方限速）。
type rateLimiter struct {
	mu    sync.Mutex
	times []time.Time
	owner *Adapter
}

// wait 阻塞到允许发起下一次请求为止。
func (l *rateLimiter) wait(ctx context.Context) error {
	if l == nil || l.owner == nil {
		return nil
	}
	limit := l.owner.RateLimit
	window := l.owner.RateWindow
	if limit <= 0 || window <= 0 {
		return nil
	}
	for {
		l.mu.Lock()
		now := time.Now()
		kept := l.times[:0]
		for _, t := range l.times {
			if now.Sub(t) < window {
				kept = append(kept, t)
			}
		}
		l.times = kept
		if len(l.times) < limit {
			l.times = append(l.times, now)
			l.mu.Unlock()
			return nil
		}
		wait := window - now.Sub(l.times[0]) + time.Millisecond
		l.mu.Unlock()

		if wait <= 0 {
			wait = time.Millisecond
		}
		if err := sleepCtx(ctx, wait); err != nil {
			return err
		}
	}
}
