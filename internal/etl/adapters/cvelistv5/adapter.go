// Package cvelistv5 实现 cvelistV5（CVEProject/cvelistV5 官方仓库）的 ETL 适配器。
//
// 抓取流程（2026-12-04 上游实测重写，详见计划 Task 7 与附录 A.1）：
//
//  1. 取增量清单 <BaseURL>/cves/deltaLog.json（**固定路径**，
//     上游没有 deltaLog.json / deltaLog_prev.json，实测均 404）；
//  2. 清单顶层是 **JSON 数组**，展平每个批次的 new + updated 得到条目列表；
//  3. 按水位线筛选：dateUpdated >= 游标水位线（含等号）；
//     零水位线（首次同步）⇒ 取窗口内全部条目；
//  4. 逐条取条目的 githubLink（**不自拼路径**）→ 解析 CVE JSON；
//  5. 归一化为 domain.SourceRecord 交给 ETL 管线。
//
// 游标语义：
//   - ETag：增量清单的 HTTP ETag（下一轮用 If-None-Match 做条件请求）；
//   - Token：增量清单的 HTTP Last-Modified（无 ETag 时用 If-Modified-Since）；
//   - LastModified：**水位线** = 已处理条目的最大 dateUpdated；
//   - Extra：failed_ids / failed_entries（本轮未成功的条目，下轮无条件重试）、
//     skipped_count（跳过条数，交给入库层记入 sync_runs.failed）。
//
// 待处理集合的口径（2026-12-04 修订）：
// 清单是上游的**变更记录集合**（滚动 30 天窗口），不是待办队列。
// 适配器在一轮内就把本轮选中的条目全部抓取并解析完毕，
// 因此"待处理集合"= 本轮**未成功**的条目（失败集合），而不是本轮选中的全部。
// 若把已成功的条目也留在待处理集合里，命中 304 的稳态轮次会把上一轮
// 全部条目重新下载一遍（上游清单实测约 10 万条量级），纯属浪费。
package cvelistv5

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/cvelistv5/cverec"
)

const (
	// DefaultBaseURL 是 cvelistV5 官方仓库的 raw 地址。
	DefaultBaseURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
	// SourceName 是来源标识，同时是 sync_state / sync_runs 的分区键。
	SourceName = "cvelistv5"
	// manifestPath 是增量清单的**固定**相对路径。
	//
	// 上游实测：只有 cves/deltaLog.json 存在（200，约 25 MB）；
	// 仓库根下的 deltaLog.json 与 deltaLog_prev.json 均 404。
	manifestPath = "cves/deltaLog.json"
	// defaultUserAgent 是缺省 User-Agent：上游对无 UA 的请求不友好。
	defaultUserAgent = "DiTing-ETL/1.0 (+https://github.com/diting/diting)"
	// defaultTimeout 是 HTTP 客户端的默认超时。
	//
	// 纪律：**禁止**直接使用没有超时的 http.DefaultClient ——
	// 上游偶尔会挂住，无超时会让整个同步任务卡死。
	//
	// 另外 cvelistv5 按年 zip 有几十 MB，整体超时不能太短：太短会把
	// 慢速下载判死（"context deadline exceeded … while reading body"）。
	defaultTimeout = 10 * time.Minute
	// defaultConcurrency 是记录级并发上限的默认值。
	defaultConcurrency = 8
	// defaultMaxFailRatio 是单轮失败率上限的默认值（20%）。
	//
	// 低于该比例时失败条目只跳过（记 failed_ids，下轮重试）；
	// 超过该比例说明上游或网络整体异常，整轮报错让管线重试。
	defaultMaxFailRatio = 0.2
	// defaultRetries 是单条记录的重试次数（指数退避）。
	defaultRetries = 3
	// defaultRetryBase 是重试退避的基数。
	defaultRetryBase = 200 * time.Millisecond
	// maxManifestBytes 限制增量清单响应体的读取上限（实测约 25 MB）。
	maxManifestBytes = 128 << 20
	// maxRecordBytes 限制单条 CVE 记录响应体的读取上限。
	maxRecordBytes = 16 << 20
)

// Adapter 是 cvelistV5 数据源适配器。
type Adapter struct {
	// BaseURL 是 cvelistV5 仓库根地址，末尾不带斜杠。
	BaseURL string
	// HTTP 是发起请求用的客户端。
	//
	// 纪律：客户端**必须**带 Timeout；传 nil 或 Timeout<=0 时适配器会
	// 复制一份并补上默认超时（60s），绝不使用无超时的 http.DefaultClient。
	HTTP *http.Client
	// UA 是请求的 User-Agent。
	UA string
	// Concurrency 是记录级并发上限，<=0 时取默认 8。
	Concurrency int
	// MaxFailRatio 是单轮失败率上限，<=0 时取默认 0.2。
	MaxFailRatio float64
	// RetryBase 是重试退避基数，<=0 时取默认 200ms。
	RetryBase time.Duration
	// Retries 是单条记录的重试次数，<0 时取默认 3。
	Retries int
}

// New 创建适配器。
//
// baseURL 为空时用 DefaultBaseURL；ua 为空时用 defaultUserAgent；
// hc 为 nil 或没有超时时，适配器会自己补上默认超时（不修改调用方的客户端）。
func New(baseURL string, hc *http.Client, ua string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(ua) == "" {
		ua = defaultUserAgent
	}
	return &Adapter{
		BaseURL:      strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTP:         hc,
		UA:           ua,
		Concurrency:  defaultConcurrency,
		MaxFailRatio: defaultMaxFailRatio,
		RetryBase:    defaultRetryBase,
		Retries:      defaultRetries,
	}
}

// Name 返回来源标识。
func (a *Adapter) Name() string { return SourceName }

// Fetch 按给定游标抓取一批记录。
//
// 失败隔离（计划 Task 7 强制约束 5）：单条记录获取/解析失败只跳过该条，
// 失败 ID 写入 Next.Extra["failed_ids"]，下轮重试；只有失败率超过
// MaxFailRatio 才返回整批错误。
//
// 返回的 Batch.Next 会回填新的 ETag、Last-Modified 与水位线。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	if err := ctx.Err(); err != nil {
		return etl.Batch{}, fmt.Errorf("cvelistv5 抓取中止：%w", err)
	}
	client := a.client()

	manifest, notModified, respETag, respLastMod, err := a.fetchManifest(ctx, client, cur)
	if err != nil {
		return etl.Batch{}, err
	}

	var selected []deltaEntry
	if notModified {
		// 304：清单未变化，服务端不返回正文。
		// 只重试上一轮**未成功**的条目；已成功的条目不重复下载。
		selected = decodeEntries(cur.Extra[extraFailedEntries])
		if len(selected) == 0 && cur.LastModified.IsZero() {
			// 冷启动兜底：游标里既没有水位线也没有失败集合，
			// 却收到了 304（条件请求命中了未知状态）→ 无条件再取一次清单，
			// 保证不漏抓。代价只是偶尔多下载一次清单。
			manifest, notModified, respETag, respLastMod, err = a.fetchManifest(ctx, client, etl.Cursor{})
			if err != nil {
				return etl.Batch{}, err
			}
			notModified = false
		}
	}
	if !notModified {
		// 水位线筛选：dateUpdated >= 水位线（含等号）；零水位线取全部。
		selected = selectEntries(flattenEntries(manifest), cur.LastModified)
		// 上一轮失败的条目无条件重试（它们的 dateUpdated 可能早于水位线）。
		selected = mergeEntries(selected, decodeEntries(cur.Extra[extraFailedEntries]))
	}

	records, failures := a.fetchRecords(ctx, client, selected)

	// 失败率超过阈值 ⇒ 整批报错（游标不会落库，下轮整批重来）。
	if len(selected) > 0 {
		ratio := float64(len(failures)) / float64(len(selected))
		if ratio > a.maxFailRatio() {
			return etl.Batch{}, fmt.Errorf("cvelistv5 本轮失败率过高：%d/%d（%.1f%%，阈值 %.1f%%）",
				len(failures), len(selected), ratio*100, a.maxFailRatio()*100)
		}
	}

	// 水位线推进 = 本轮所选条目的最大 dateUpdated（不得抬到 max+ε）。
	watermark := maxEntryTime(selected)
	if cur.LastModified.After(watermark) {
		watermark = cur.LastModified
	}

	next := etl.Cursor{
		ETag:         respETag,
		Token:        respLastMod,
		LastModified: watermark,
		Extra:        mergeExtra(cur),
	}
	// 待处理集合 = 本轮未成功的条目。
	next.Extra[extraFailedIDs] = encodeIDs(failureIDs(failures))
	next.Extra[extraFailedEntries] = encodeEntries(failureEntries(failures))
	next.Extra[extraSkippedCount] = strconv.Itoa(len(failures))
	// 旧游标里可能残留 pending_* 字段（早期口径），清掉避免误导。
	delete(next.Extra, extraPendingIDs)
	delete(next.Extra, extraPendingEntries)

	return etl.Batch{Records: records, Next: next}, nil
}

// fetchManifest 取增量清单。
//
// 返回 (批次, 是否 304, 新的 ETag, 新的 Last-Modified, 错误)。
//
// 条件请求口径：优先 ETag + If-None-Match；没有 ETag 时用
// Last-Modified + If-Modified-Since。**不得**把 GitHub blob SHA 当
// `sha256:` 校验值（格式不匹配，兜底形同虚设），因此 ETag 缺失时
// 干脆不发条件头，而不是伪造校验值。
func (a *Adapter) fetchManifest(ctx context.Context, client *http.Client, cur etl.Cursor) (
	[]deltaBatch, bool, string, string, error) {

	req, err := a.newRequest(ctx, a.manifestURL())
	if err != nil {
		return nil, false, "", "", err
	}
	etag := strings.TrimSpace(cur.ETag)
	lastMod := strings.TrimSpace(cur.Token)
	switch {
	case etag != "":
		req.Header.Set("If-None-Match", etag)
	case lastMod != "":
		req.Header.Set("If-Modified-Since", lastMod)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, false, "", "", fmt.Errorf("请求增量清单 %s 失败：%w", manifestPath, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		// 内容未变：保留调用方传入的 ETag / Last-Modified。
		return nil, true, etag, lastMod, nil
	case http.StatusOK:
	default:
		return nil, false, "", "", fmt.Errorf("请求增量清单 %s 返回非 2xx 状态码：%d", manifestPath, resp.StatusCode)
	}

	body, err := readBody(resp.Body, maxManifestBytes)
	if err != nil {
		return nil, false, "", "", fmt.Errorf("读取增量清单 %s 响应体失败：%w", manifestPath, err)
	}
	batches, err := parseManifest(body)
	if err != nil {
		return nil, false, "", "", err
	}
	return batches, false,
		strings.TrimSpace(resp.Header.Get("ETag")),
		strings.TrimSpace(resp.Header.Get("Last-Modified")),
		nil
}

// recordResult 是一条记录的抓取结果。
type recordResult struct {
	// rec 是解析成功的记录；失败时为 nil。
	rec domain.SourceRecord
	// entry 是该记录对应的清单条目。
	entry deltaEntry
	// err 是失败原因（成功时为 nil）。
	err error
}

// fetchRecords 并发抓取并解析本轮选中的全部条目。
//
// 并发上限由 Concurrency 控制（默认 8）；单条失败重试 Retries 次
// （指数退避），仍失败则跳过该条并计入 failures —— 不中断整批。
func (a *Adapter) fetchRecords(ctx context.Context, client *http.Client, selected []deltaEntry) (
	[]domain.SourceRecord, []deltaEntry) {

	if len(selected) == 0 {
		return nil, nil
	}
	results := make([]recordResult, len(selected))
	limit := a.concurrency()
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup

	for i, entry := range selected {
		wg.Add(1)
		go func(idx int, e deltaEntry) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = recordResult{entry: e, err: ctx.Err()}
				return
			}
			raw, err := a.fetchRecord(ctx, client, e)
			if err != nil {
				results[idx] = recordResult{entry: e, err: err}
				return
			}
			rec, err := cverec.Parse(raw, e.CVEID)
			if err != nil {
				results[idx] = recordResult{entry: e, err: fmt.Errorf("解析 %s 失败：%w", e.CVEID, err)}
				return
			}
			results[idx] = recordResult{rec: rec, entry: e}
		}(i, entry)
	}
	wg.Wait()

	records := make([]domain.SourceRecord, 0, len(selected))
	failures := make([]deltaEntry, 0)
	for _, r := range results {
		if r.err != nil {
			failures = append(failures, r.entry)
			continue
		}
		records = append(records, r.rec)
	}
	return records, failures
}

// fetchRecord 取单条 CVE 记录，失败时按指数退避重试。
func (a *Adapter) fetchRecord(ctx context.Context, client *http.Client, e deltaEntry) ([]byte, error) {
	link := strings.TrimSpace(e.GitHubLink)
	if link == "" {
		return nil, fmt.Errorf("清单条目 %s 没有 githubLink，无法定位记录", e.CVEID)
	}
	var lastErr error
	for attempt := 0; attempt <= a.retries(); attempt++ {
		if attempt > 0 {
			delay := a.retryBase() * time.Duration(1<<uint(attempt-1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		body, err := a.getRecord(ctx, client, link)
		if err == nil {
			return body, nil
		}
		lastErr = err
		if !retryableError(err) {
			break
		}
	}
	return nil, lastErr
}

// getRecord 发一次 GET 取记录正文。
func (a *Adapter) getRecord(ctx context.Context, client *http.Client, link string) ([]byte, error) {
	req, err := a.newRequest(ctx, link)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 %s 失败：%w", link, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{url: link, status: resp.StatusCode}
	}
	body, err := readBody(resp.Body, maxRecordBytes)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应体失败：%w", link, err)
	}
	return body, nil
}

// statusError 是记录 HTTP 状态码非 200 的错误。
type statusError struct {
	// url 是请求地址。
	url string
	// status 是 HTTP 状态码。
	status int
}

// Error 实现 error。
func (e *statusError) Error() string {
	return fmt.Sprintf("请求 %s 返回非 2xx 状态码：%d", e.url, e.status)
}

// retryableError 判断错误是否值得重试。
//
// 404 / 410 说明记录确实不存在，重试没有意义；其余错误（5xx、网络抖动）
// 都值得按指数退避重试。
func retryableError(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.status != http.StatusNotFound && se.status != http.StatusGone
	}
	return true
}

// client 返回发起请求用的客户端，**保证带超时**。
func (a *Adapter) client() *http.Client {
	if a.HTTP != nil {
		// 复制一份再补超时：不修改调用方传入的客户端。
		c := *a.HTTP
		if c.Timeout <= 0 {
			c.Timeout = defaultTimeout
		}
		return &c
	}
	// 禁止直接用 http.DefaultClient（没有超时）。
	return &http.Client{Timeout: defaultTimeout}
}

// newRequest 构造带 UA 的 GET 请求。
func (a *Adapter) newRequest(ctx context.Context, url string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败：%w", err)
	}
	if ua := strings.TrimSpace(a.UA); ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

// manifestURL 拼出增量清单的完整地址（固定路径 cves/deltaLog.json）。
func (a *Adapter) manifestURL() string {
	return a.url(manifestPath)
}

// url 拼接 BaseURL 与相对路径。
func (a *Adapter) url(parts ...string) string {
	base := strings.TrimRight(strings.TrimSpace(a.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	segs := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), "/")
		if p != "" {
			segs = append(segs, p)
		}
	}
	return base + "/" + strings.Join(segs, "/")
}

// concurrency 返回记录级并发上限。
func (a *Adapter) concurrency() int {
	if a.Concurrency <= 0 {
		return defaultConcurrency
	}
	return a.Concurrency
}

// maxFailRatio 返回单轮失败率上限。
func (a *Adapter) maxFailRatio() float64 {
	if a.MaxFailRatio <= 0 {
		return defaultMaxFailRatio
	}
	return a.MaxFailRatio
}

// retries 返回单条记录的重试次数。
func (a *Adapter) retries() int {
	if a.Retries < 0 {
		return defaultRetries
	}
	return a.Retries
}

// retryBase 返回重试退避基数。
func (a *Adapter) retryBase() time.Duration {
	if a.RetryBase <= 0 {
		return defaultRetryBase
	}
	return a.RetryBase
}

// entryIDs 返回条目列表的 CVE ID 列表。
func entryIDs(entries []deltaEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if id := normalizeCVEID(e.CVEID); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// failureIDs 返回失败条目的 CVE ID 列表。
func failureIDs(failures []deltaEntry) []string {
	return entryIDs(failures)
}

// failureEntries 返回失败条目列表。
func failureEntries(failures []deltaEntry) []deltaEntry {
	return failures
}

// readBody 读取响应体，超过上限时截断（后续 JSON 解析会报错，不会静默吞掉）。
func readBody(r io.Reader, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, limit))
}
