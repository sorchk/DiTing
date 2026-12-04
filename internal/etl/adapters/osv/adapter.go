// Package osv 实现 OSV（Open Source Vulnerabilities）数据源的适配器。
//
// 数据形态（控制器 2026-12-04 实测）：
//   - 生态全量包：`<BucketURL>/<生态>/all.zip`（返回 application/zip）；
//     实测大小 npm 223.3MB / PyPI 38.5MB / Go 13.2MB / Maven 10.6MB /
//     Debian 90.3MB / Alpine 10.2MB。
//   - 包内每个 entry 是一个 OSV JSON（advisory）。
//
// OSV **没有增量接口**：生态包是全量快照。因此增量靠条件请求
// （ETag / If-None-Match，无 ETag 时用 Last-Modified / If-Modified-Since）
// 做 304 短路 —— 包没变就什么都不做。
package osv

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

// SourceName 是来源标识。
const SourceName = "osv"

// DefaultBaseURL 是生态包所在的 GCS 桶地址。
const DefaultBaseURL = "https://storage.googleapis.com/osv-vulnerabilities"

// DefaultTimeout 是单次 HTTP 请求超时。
const DefaultTimeout = 60 * time.Second

// defaultUserAgent 是缺省 User-Agent。
const defaultUserAgent = "DiTing-ETL/1.0 (+local)"

// maxRecordBytes 限制单条 advisory 的大小（正常记录几十 KB）。
const maxRecordBytes = 32 << 20

// 游标 Extra 键名。
const (
	// extraFailedIDs 记录本轮解析失败的 advisory ID。
	extraFailedIDs = "failed_ids"
	// extraSkippedCount 记录本轮跳过的记录数。
	extraSkippedCount = "skipped_count"
)

// Adapter 是 OSV 生态包适配器。
type Adapter struct {
	// BaseURL 是生态包桶地址。
	BaseURL string
	// HTTP 是注入的 HTTP 客户端（nil 时新建带默认超时的客户端）。
	HTTP *http.Client
	// Ecosystems 是要同步的生态列表。
	Ecosystems []string
	// UserAgent 是请求 User-Agent。
	UserAgent string
}

// New 构造 OSV 适配器。
func New(baseURL string, httpClient *http.Client, ecosystems []string, userAgent string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = defaultUserAgent
	}
	if len(ecosystems) == 0 {
		ecosystems = []string{"npm", "PyPI", "Go", "Maven", "Debian", "Alpine"}
	}
	return &Adapter{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTP:       httpClient,
		Ecosystems: ecosystems,
		UserAgent:  userAgent,
	}
}

// Name 返回来源标识。
func (a *Adapter) Name() string { return SourceName }

// client 返回带超时的 HTTP 客户端（注入的客户端缺超时时克隆补齐）。
func (a *Adapter) client() *http.Client {
	if a.HTTP == nil {
		return &http.Client{Timeout: DefaultTimeout}
	}
	if a.HTTP.Timeout <= 0 {
		c := *a.HTTP
		c.Timeout = DefaultTimeout
		return &c
	}
	return a.HTTP
}

// Fetch 抓取全部生态的 advisory。
//
// 生态包是全量快照：命中 304（ETag 未变）时该生态直接跳过，不解压。
// 单个生态下载或解析失败只跳过该生态，不影响其它生态。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	var (
		records   []domain.SourceRecord
		failedIDs []string
		skipped   int
	)
	// Next.Extra 只合并不清空：上一轮的失败信息要继续带下去。
	next := etl.Cursor{ETag: cur.ETag, Token: cur.Token, LastModified: cur.LastModified}
	next.Extra = map[string]string{}
	for k, v := range cur.Extra {
		next.Extra[k] = v
	}

	for _, eco := range a.Ecosystems {
		eco = strings.TrimSpace(eco)
		if eco == "" {
			continue
		}
		recs, failed, skippedHere, err := a.fetchEcosystem(ctx, eco, cur.ETag)
		if err != nil {
			// 单生态失败：跳过该生态，继续其它生态（不允许中断整批）。
			failedIDs = append(failedIDs, eco)
			skipped++
			continue
		}
		records = append(records, recs...)
		failedIDs = append(failedIDs, failed...)
		skipped += skippedHere
	}

	if len(failedIDs) > 0 {
		next.Extra[extraFailedIDs] = strings.Join(failedIDs, ",")
	} else {
		delete(next.Extra, extraFailedIDs)
	}
	next.Extra[extraSkippedCount] = strconv.Itoa(skipped)
	return etl.Batch{Records: records, Next: next}, nil
}

// fetchEcosystem 抓取一个生态的全量包。
//
// 返回：记录、解析失败的 advisory ID、跳过条数、错误。
func (a *Adapter) fetchEcosystem(ctx context.Context, eco, etag string) ([]domain.SourceRecord, []string, int, error) {
	url := fmt.Sprintf("%s/%s/all.zip", a.BaseURL, eco)
	body, notModified, err := a.download(ctx, url, etag)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("下载生态包 %s 失败：%w", eco, err)
	}
	if notModified {
		// 包未变化：没有新数据。
		return nil, nil, 0, nil
	}

	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, nil, 0, fmt.Errorf("打开生态包 %s 失败：%w", eco, err)
	}

	var (
		records []domain.SourceRecord
		failed  []string
		skipped int
	)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			skipped++
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, maxRecordBytes))
		rc.Close()
		if err != nil {
			skipped++
			continue
		}
		rec, perr := parseAdvisory(eco, raw)
		if perr != nil {
			failed = append(failed, f.Name)
			skipped++
			continue
		}
		records = append(records, rec)
	}
	return records, failed, skipped, nil
}

// download 下载生态包；命中 304 时返回 notModified=true。
func (a *Adapter) download(ctx context.Context, url, etag string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", a.UserAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := a.client().Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<31))
	if err != nil {
		return nil, false, err
	}
	return raw, false, nil
}
