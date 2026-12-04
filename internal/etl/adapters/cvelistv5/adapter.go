// Package cvelistv5 实现 cvelistV5（CVEProject/cvelistV5 官方仓库）的 ETL 适配器。
//
// 抓取流程：
//
//  1. 取 <BaseURL>/deltaLog.json 与 <BaseURL>/deltaLog_prev.json；
//  2. 两者做差集并结合游标水位线过滤，得到本轮需要更新的 CVE ID；
//  3. 逐个取 <BaseURL>/cves/<年>/<4 位编号>/<CVE-ID>.json；
//  4. 解析为 domain.SourceRecord 交给 ETL 管线。
//
// 增量游标：Cursor.Token 携带 deltaLog.json 的 ETag，下一轮用 If-None-Match
// 做条件请求。服务端返回 304（deltaLog 未发生变化）时不重新下载全量 deltaLog，
// 改用游标里保存的变更集（Extra["pending_ids"]）继续处理，避免重复下载大文件。
package cvelistv5

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

const (
	// DefaultBaseURL 是 cvelistV5 官方仓库的 raw 地址。
	DefaultBaseURL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main"
	// SourceName 是来源标识，同时是 sync_state / sync_runs 的分区键。
	SourceName = "cvelistv5"
	// defaultUserAgent 是缺省 User-Agent：上游对无 UA 的请求不友好。
	defaultUserAgent = "DiTing-ETL/1.0 (+https://github.com/diting/diting)"
	// extraPendingIDs 是游标扩展字段名，存放本轮 delta diff 得到的 CVE ID 列表（逗号分隔）。
	//
	// 作用：deltaLog.json 返回 304 时服务端不再返回正文，适配器据此复用上一轮的
	// 变更集，既不重新下载全量 deltaLog，也不会漏抓已知需要更新的条目。
	extraPendingIDs = "pending_ids"
	// maxResponseBytes 限制单个响应体的读取上限，避免异常响应打爆内存。
	maxResponseBytes = 64 << 20
)

// Adapter 是 cvelistV5 数据源适配器。
//
// HTTP 客户端由调用方注入（超时策略属于调用方的编排职责），
// 适配器不新建客户端。
type Adapter struct {
	// BaseURL 是 cvelistV5 仓库根地址，末尾不带斜杠。
	BaseURL string
	// HTTP 是发起请求用的客户端，nil 时使用 http.DefaultClient。
	HTTP *http.Client
	// UA 是请求的 User-Agent，nil 客户端时也不会为空。
	UA string
}

// New 创建适配器。
//
// baseURL 为空时用 DefaultBaseURL；ua 为空时用 defaultUserAgent；
// hc 为 nil 时用 http.DefaultClient（不新建带超时的客户端，超时由调用方决定）。
func New(baseURL string, hc *http.Client, ua string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(ua) == "" {
		ua = defaultUserAgent
	}
	return &Adapter{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		HTTP:    hc,
		UA:      ua,
	}
}

// Name 返回来源标识。
func (a *Adapter) Name() string { return SourceName }

// Fetch 按给定游标抓取一批记录。
//
// 游标语义：
//   - Token（回退 ETag）携带 deltaLog.json 的 ETag，作为 If-None-Match 条件；
//   - LastModified 是水位线（上次处理到的最新 dateUpdated）；
//   - Extra["pending_ids"] 是上一轮的变更集，服务端返回 304 时直接复用。
//
// 返回的 Batch.Next 会回填新的 ETag 与水位线，供下一轮增量使用。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	if err := ctx.Err(); err != nil {
		return etl.Batch{}, fmt.Errorf("cvelistv5 抓取中止：%w", err)
	}
	client := a.client()

	etag := strings.TrimSpace(cur.Token)
	if etag == "" {
		etag = strings.TrimSpace(cur.ETag)
	}

	current, notModified, respETag, err := a.fetchDeltaLog(ctx, client, etag)
	if err != nil {
		return etl.Batch{}, err
	}

	var (
		changed []string
		newest  time.Time
		pending string
	)
	if notModified {
		// 304：deltaLog.json 自上一轮起没有变化。
		// 这里不重新下载全量 deltaLog，直接沿用游标里保存的变更集继续处理。
		// 这些 ID 上一轮已经抓到过，重抓是幂等的（入库层按唯一键去重），
		// 宁可重复抓取也不漏抓。
		changed = splitIDs(cur.Extra[extraPendingIDs])
		if len(changed) == 0 {
			// 游标里没有保存变更集（例如来自旧版本游标）：退化为无条件再取一次，
			// 保证不漏抓。代价只是偶尔多下载一次 deltaLog。
			current, notModified, respETag, err = a.fetchDeltaLog(ctx, client, "")
			if err != nil {
				return etl.Batch{}, err
			}
		}
	}
	if !notModified {
		prev, err := a.fetchDeltaLogPrev(ctx, client)
		if err != nil {
			return etl.Batch{}, err
		}
		changed = diffDeltaItems(current, prev, cur.LastModified)
		newest = maxItemTime(current)
		pending = strings.Join(changed, ",")
	}

	records := make([]domain.SourceRecord, 0, len(changed))
	for _, id := range changed {
		raw, err := a.fetchCVEJSON(ctx, client, id)
		if err != nil {
			return etl.Batch{}, err
		}
		rec, err := parseCVEDocument(raw, id)
		if err != nil {
			return etl.Batch{}, fmt.Errorf("解析 %s 失败：%w", id, err)
		}
		records = append(records, rec)
	}

	// 水位线只前进不后退：上游时间戳回退时沿用旧值，避免漏抓。
	lastModified := cur.LastModified
	if newest.After(lastModified) {
		lastModified = newest
	}

	next := etl.Cursor{
		ETag:         respETag,
		Token:        respETag,
		LastModified: lastModified,
		Extra:        map[string]string{extraPendingIDs: pending},
	}
	return etl.Batch{Records: records, Next: next}, nil
}

// client 返回发起请求用的客户端。
func (a *Adapter) client() *http.Client {
	if a.HTTP != nil {
		return a.HTTP
	}
	return http.DefaultClient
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

// newRequest 构造带 UA 的 GET 请求。
func (a *Adapter) newRequest(ctx context.Context, client *http.Client, url string) (*http.Request, error) {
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

// fetchDeltaLog 取 deltaLog.json。
//
// 返回 (条目, 是否 304, 新的 ETag, 错误)。
// etag 非空时使用 If-None-Match 条件请求。
func (a *Adapter) fetchDeltaLog(ctx context.Context, client *http.Client,
	etag string) ([]deltaItem, bool, string, error) {

	req, err := a.newRequest(ctx, client, a.url("deltaLog.json"))
	if err != nil {
		return nil, false, "", err
	}
	if etag != "" {
		// 条件请求：内容未变时服务端返回 304，避免重复下载全量 deltaLog。
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, "", fmt.Errorf("请求 deltaLog.json 失败：%w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		// 内容未变：沿用调用方传入的 ETag。
		return nil, true, etag, nil
	case http.StatusOK:
	default:
		return nil, false, "", fmt.Errorf("请求 deltaLog.json 返回非 2xx 状态码：%d", resp.StatusCode)
	}

	body, err := readBody(resp.Body)
	if err != nil {
		return nil, false, "", fmt.Errorf("读取 deltaLog.json 响应体失败：%w", err)
	}
	items, err := parseDeltaLog(body)
	if err != nil {
		return nil, false, "", fmt.Errorf("解析 deltaLog.json 失败：%w", err)
	}
	newETag := strings.TrimSpace(resp.Header.Get("ETag"))
	if newETag == "" {
		// 服务端没有给 ETag 时用内容摘要兜底，保证下一轮仍能发条件请求。
		newETag = contentDigest(body)
	}
	return items, false, newETag, nil
}

// fetchDeltaLogPrev 取 deltaLog_prev.json（上一周期的变更集，用于做差集）。
func (a *Adapter) fetchDeltaLogPrev(ctx context.Context, client *http.Client) ([]deltaItem, error) {
	req, err := a.newRequest(ctx, client, a.url("deltaLog_prev.json"))
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 deltaLog_prev.json 失败：%w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("请求 deltaLog_prev.json 返回非 2xx 状态码：%d", resp.StatusCode)
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取 deltaLog_prev.json 响应体失败：%w", err)
	}
	items, err := parseDeltaLog(body)
	if err != nil {
		return nil, fmt.Errorf("解析 deltaLog_prev.json 失败：%w", err)
	}
	return items, nil
}

// fetchCVEJSON 取单个 CVE 记录的原始 JSON。
func (a *Adapter) fetchCVEJSON(ctx context.Context, client *http.Client, id string) ([]byte, error) {
	req, err := a.newRequest(ctx, client, a.cveURL(id))
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 %s 失败：%w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("请求 %s 返回非 2xx 状态码：%d", id, resp.StatusCode)
	}
	body, err := readBody(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应体失败：%w", id, err)
	}
	return body, nil
}

// cveURL 拼出 CVE 记录在仓库中的路径：cves/<年>/<4 位编号>/<CVE-ID>.json。
func (a *Adapter) cveURL(id string) string {
	year, dir := splitCVEID(id)
	if year == "" || dir == "" {
		return a.url("cves", id+".json")
	}
	return a.url("cves", year, dir, id+".json")
}

// splitCVEID 把 CVE ID 拆成仓库里的年份目录与编号目录。
//
//	CVE-2024-0001  → ("2024", "0001")
//	CVE-2024-1234  → ("2024", "1234")
//	CVE-2024-12345 → ("2024", "2345")：去掉前导零后取末 4 位
//
// 编号目录固定 4 位（上游仓库的目录约定），不足 4 位补零。
func splitCVEID(id string) (year, dir string) {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(id)), "-")
	if len(parts) < 3 {
		return "", ""
	}
	year = parts[1]
	num := parts[2]
	trimmed := strings.TrimLeft(num, "0")
	if trimmed == "" {
		trimmed = "0"
	}
	if len(trimmed) > 4 {
		dir = trimmed[len(trimmed)-4:]
	} else {
		dir = strings.Repeat("0", 4-len(trimmed)) + trimmed
	}
	return year, dir
}

// readBody 读取响应体，超过上限时截断（后续 JSON 解析会报错，不会静默吞掉）。
func readBody(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxResponseBytes))
}

// contentDigest 计算响应内容摘要，用作缺失 ETag 时的兜底校验值。
func contentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// deltaItem 是 deltaLog.json 中的一个条目。
type deltaItem struct {
	CVEID         string `json:"cveId"`
	DatePublished string `json:"datePublished"`
	DateUpdated   string `json:"dateUpdated"`
}

// deltaLogEnvelope 兼容 deltaLog.json 的几种外层结构：
//
// 官方仓库是 {"deltaLog":{"version":..,"items":[..]}}，
// 计划文档里写的是 {"cveItems":[..]}，两种都要能读。
type deltaLogEnvelope struct {
	DeltaLog struct {
		Version string      `json:"version"`
		Items   []deltaItem `json:"items"`
	} `json:"deltaLog"`
	CVEItems []deltaItem `json:"cveItems"`
	Items    []deltaItem `json:"items"`
}

// parseDeltaLog 解析 deltaLog 正文，返回条目列表。
//
// 结构已知但条目为空时返回空列表（空 deltaLog 是合法状态，不是错误）；
// 结构完全无法识别时返回错误，避免静默漏抓。
func parseDeltaLog(body []byte) ([]deltaItem, error) {
	var env deltaLogEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, err
	}
	switch {
	case len(env.DeltaLog.Items) > 0:
		return env.DeltaLog.Items, nil
	case len(env.CVEItems) > 0:
		return env.CVEItems, nil
	case len(env.Items) > 0:
		return env.Items, nil
	}
	if env.DeltaLog.Version != "" || env.CVEItems != nil || env.Items != nil {
		return nil, nil
	}
	return nil, errors.New("deltaLog 结构无法识别（缺少 deltaLog.items / cveItems / items）")
}

// diffDeltaItems 计算本轮需要更新的 CVE ID。
//
// 规则：
//   - 当前 deltaLog 中有、上一周期 deltaLog 中没有的条目 → 本轮变更，取；
//   - 两边都有、但更新时间晚于游标水位线的条目 → 抓取频率慢于上游发布节奏时
//     仍会被重新取到，取；
//   - 其余条目 → 未变更，跳过。
//
// 返回值按字典序排序，保证同一批输入的输出稳定可复现。
func diffDeltaItems(current, prev []deltaItem, watermark time.Time) []string {
	prevIDs := make(map[string]bool, len(prev))
	for _, it := range prev {
		if id := normalizeCVEID(it.CVEID); id != "" {
			prevIDs[id] = true
		}
	}
	seen := make(map[string]bool, len(current))
	out := make([]string, 0, len(current))
	for _, it := range current {
		id := normalizeCVEID(it.CVEID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if !prevIDs[id] {
			out = append(out, id)
			continue
		}
		if watermark.IsZero() {
			// 没有水位线（首次同步）时，只取"当前有、上一轮没有"的差集，
			// 否则会把上一周期已处理过的条目重复抓一遍。
			continue
		}
		if t, ok := parseTime(it.DateUpdated); ok && t.After(watermark) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// maxItemTime 返回条目中最新的更新时间。
func maxItemTime(items []deltaItem) time.Time {
	var newest time.Time
	for _, it := range items {
		if t, ok := parseTime(it.DateUpdated); ok && t.After(newest) {
			newest = t
		}
	}
	return newest
}

// splitIDs 解析逗号分隔的 CVE ID 列表。
func splitIDs(s string) []string {
	out := make([]string, 0)
	for _, part := range strings.Split(s, ",") {
		if id := normalizeCVEID(part); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// normalizeCVEID 归一化 CVE ID：去空白并转大写。
func normalizeCVEID(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

// parseTime 解析上游时间戳（RFC3339，允许带毫秒）。
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
