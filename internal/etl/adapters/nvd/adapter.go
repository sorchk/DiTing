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
	"errors"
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
	//
	// NVD 单页 JSON 可达数十 MB（2000 条/页，含 configurations / references），
	// 整体超时必须留足余量：默认 60s 会把慢速下载判死，报
	// "context deadline exceeded (Client.Timeout or context cancellation while reading body)"。
	defaultTimeout = 10 * time.Minute
	// defaultResultsPerPage 是缺省分页大小（上游上限 2000）。
	defaultResultsPerPage = 2000
	// minResultsPerPage 是分页大小的下限：响应体超限时靠调小分页重试，
	// 但不能无限调小（页数会爆炸）。
	minResultsPerPage = 200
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
	// maxPages 是单个窗口内的最大页数（防御上游异常，避免死循环）。
	maxPages = 100000
)

// maxResponseBytes 限制单个响应体的读取上限。
//
// 用 var 而不是 const：测试需要临时调小它来验证"响应体超限 → 调小分页重试"。
var maxResponseBytes int64 = 64 << 20

const (
	// extraNextStart 是游标里"下一个窗口起点"的键名。
	extraNextStart = "next_start"
	// extraFailedIDs 是游标里"本轮解析失败的 CVE ID"的键名。
	extraFailedIDs = "failed_ids"
	// extraSkippedCount 是游标里"本轮跳过记录数"的键名。
	extraSkippedCount = "skipped_count"
	// extraMore 是游标里"还有后续窗口"的键名（值为 "true" 时表示还有）。
	extraMore = "more"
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

// Fetch 抓取**一个窗口**的 NVD 记录。
//
// 窗口语义（NVD 单次查询跨度上限 120 天，控制器裁定 2026-12-04）：
// 一次 Fetch 只返回一个窗口，多窗推进由管线循环完成 —— 这样每轮结束都能
// 持久化游标，进程中断只丢一个窗口的进度，而不是整段全量。
//
// 窗口起点：
//   - 游标 Extra["next_start"]（上一窗的下一起点）优先；
//   - 否则用游标 LastModified（增量水位线，作为 lastModStartDate 的下界）；
//   - 都没有则从 earliestDate（1999-01-01）起全量回溯——单窗取不到全量，
//     由多个 ≤120 天的窗口拼接而成。
//
// 游标语义：
//   - LastModified 是增量水位线，只前进不后退；
//   - Extra["more"] 为 true 表示还有后续窗口；
//   - Extra["next_start"] 是下一个窗口的起点（= 本窗终点，端点重叠由入库层
//     幂等去重，保证窗口之间没有时间缝隙）；
//   - Extra["failed_ids"] / Extra["skipped_count"] 记录解析失败的 CVE。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	start, err := a.windowStart(cur)
	if err != nil {
		return etl.Batch{}, err
	}
	now := time.Now().UTC()

	if start.After(now) {
		// 游标指向未来，已经没有可抓取的数据。
		return etl.Batch{Records: nil, Next: a.nextCursor(cur, cur.LastModified, "", false, nil, 0)}, nil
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

	maxLM := cur.LastModified
	if res.maxLastModified.After(maxLM) {
		maxLM = res.maxLastModified
	}

	// 还有后续窗口：下一窗起点 = 本窗终点（端点重叠，不留时间缝隙）。
	nextStart := ""
	more := false
	if !reachedNow {
		nextStart = end.UTC().Format(dateLayout)
		more = true
	}
	// 单窗条数封顶时，本窗已抓完但仍有后续窗口 —— 游标指向下一窗起点。
	if a.MaxRecords > 0 && len(res.records) >= a.MaxRecords && nextStart == "" && !reachedNow {
		nextStart = end.UTC().Format(dateLayout)
		more = true
	}

	return etl.Batch{Records: res.records, Next: a.nextCursor(cur, maxLM, nextStart, more, res.failedIDs, res.skipped)}, nil
}

// nextCursor 组装返回的游标：保留调用方的 Extra 键（只合并不清空），
// 再写入本轮的窗口与失败统计。
func (a *Adapter) nextCursor(cur etl.Cursor, maxLastModified time.Time, nextStart string, more bool, failedIDs []string, skipped int) etl.Cursor {
	next := etl.Cursor{ETag: cur.ETag, Token: cur.Token, LastModified: maxLastModified}
	next.Extra = map[string]string{}
	for k, v := range cur.Extra {
		next.Extra[k] = v
	}
	next.Extra[extraNextStart] = nextStart
	next.Extra[extraSkippedCount] = strconv.Itoa(skipped)
	if len(failedIDs) > 0 {
		// 失败 ID 跨轮累计（只合并不清空）：已有值在前，本轮追加。
		if prev := next.Extra[extraFailedIDs]; prev != "" {
			next.Extra[extraFailedIDs] = prev + "," + strings.Join(failedIDs, ",")
		} else {
			next.Extra[extraFailedIDs] = strings.Join(failedIDs, ",")
		}
	}
	if more {
		next.Extra[extraMore] = "true"
	} else {
		delete(next.Extra, extraMore)
	}
	return next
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
			// 响应体超限：这一页的记录太密（分页太大）。调小分页后重试同一页，
			// 而不是把这一轮同步判死 —— 否则这个窗口永远抓不完。
			if errors.Is(err, errResponseTooLarge) && a.resultsPerPage() > minResultsPerPage {
				size := a.resultsPerPage() / 2
				if size < minResultsPerPage {
					size = minResultsPerPage
				}
				a.ResultsPerPage = size
				q.Set("resultsPerPage", strconv.Itoa(size))
				page-- // 重试同一页（for 的 page++ 会把它补回来）
				continue
			}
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
			if readErr == nil {
				return body, nil
			}
			// 响应体超限：调小分页也没用（同样的大小），直接上报，由调用方处理。
			if errors.Is(readErr, errResponseTooLarge) {
				return nil, readErr
			}
			// 读体失败（连接被重置、网络抖动、空闲超时）说明这一页**没拿到**，
			// 属于可重试的瞬时故障：退避后重发同一个请求。
			// 直接判死会让整轮同步白跑（前面的窗口都白抓了）。
			lastErr = fmt.Errorf("读取 NVD 响应失败：%w", readErr)
			if attempt == a.maxRetries() {
				break
			}
			if err := sleepCtx(ctx, a.backoff(attempt)); err != nil {
				return nil, err
			}
			continue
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

// errResponseTooLarge 表示响应体超过了 maxResponseBytes 上限。
//
// 用哨兵错误而不是普通错误：调用方据此判断"这一页太重"，调小分页后重试，
// 而不是简单地把它当成一次失败。
var errResponseTooLarge = errors.New("NVD 响应体超过上限")

// readBody 读取响应体（带上限）。
//
// 上限用"多读 1 字节"的方式判断：io.LimitReader 只会**静默截断**，
// 截断后的 JSON 解析会报"意外的结尾"，看不出真正原因是响应体太大。
func readBody(resp *http.Response) ([]byte, error) {
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxResponseBytes {
		return nil, fmt.Errorf("%w（%d 字节）", errResponseTooLarge, maxResponseBytes)
	}
	return data, nil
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
