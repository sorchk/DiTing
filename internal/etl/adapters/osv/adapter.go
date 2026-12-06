// Package osv 实现 OSV（Open Source Vulnerabilities）数据源的适配器。
//
// 数据形态（控制器 2026-12-04/05 实测）：
//   - 生态全量包：`<BucketURL>/<生态目录名>/all.zip`（返回 application/zip）；
//     实测大小 npm 223.3MB / PyPI 38.5MB / Go 13.2MB / Maven 10.6MB /
//     Debian 90.3MB / Alpine 10.2MB。
//   - 包内每个 entry 是一个 OSV JSON（advisory）。
//
// OSV **没有增量接口**：生态包是全量快照。因此增量靠条件请求
// （ETag / If-None-Match）做 304 短路 —— 包没变就整个生态跳过。
//
// 三个必须记住的坑（都在本文件里处理掉了）：
//  1. 桶里的生态目录名**首字母大写**（PyPI / Go / Maven / Debian / Alpine），
//     配置侧用小写名，直接拼 URL 会 404。映射见 ecosystems.go。
//  2. 生态包是全量快照且很大（npm 22 万条 / 223MB），一次性抓完会让
//     单次内存占用失控；本适配器按「生态 → entry 窗口」分片，
//     每轮只交出一段 entry，进度记在游标里。
//  3. 单个生态失败若被静默跳过，调度器会把这次同步记成成功 ——
//     这里把失败写进游标的 etl.ExtraKeyErrors，由管线把本次同步标记为失败。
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
//
// OSV 的生态包是**大 zip**（npm 生态约 214MB），整体超时必须留足余量：
// 60s 会把慢速下载判死，报
// "context deadline exceeded (Client.Timeout or context cancellation while reading body)"。
const DefaultTimeout = 10 * time.Minute

// defaultUserAgent 是缺省 User-Agent。
const defaultUserAgent = "DiTing-ETL/1.0 (+local)"

// maxRecordBytes 限制单条 advisory 的大小（正常记录几十 KB）。
const maxRecordBytes = 32 << 20

// maxPackageBytes 限制单个生态包的大小（npm 223MB，留出余量）。
const maxPackageBytes = 1 << 30

// windowEntries 是单个窗口最多处理的 advisory 条数。
//
// 窗口太大 → 单次内存占用高（每条记录都带 raw JSON）；
// 窗口太小 → 窗口轮次多（每轮一次游标落库）。5000 条一轮时，
// 六个生态合计约 80 轮，远低于管线默认的 1000 轮上限。
const windowEntries = 5000

// 游标 Extra 键名。
const (
	// extraEco 是当前处理的生态（基础生态名，小写）。
	extraEco = "osv_eco"
	// extraEntry 是当前生态内下一条待处理 entry 的序号。
	extraEntry = "osv_entry"
	// extraETagPrefix + 生态名 是「当前正在处理的这个包」的 ETag。
	//
	// 用途只有一个：续传时判断包体是不是变了。包变了 → entry 序号失效 →
	// 从头开始。它**不能**拿去做条件请求，原因见 extraDoneETagPrefix。
	extraETagPrefix = "osv_etag:"
	// extraDoneETagPrefix + 生态名 是「该生态已完整入库的那份快照」的 ETag。
	//
	// 只有这个 etag 才允许拿去做 If-None-Match 条件请求：服务端返回 304
	// 意味着「这份快照我们已经完整入库了」，跳过该生态是对的。
	//
	// 为什么必须和 extraETagPrefix 分开：某个生态在一轮里没跑完就被中断
	// （进程被杀 / 某窗口解析失败后跳到下一个生态）时，它只写下了
	// extraETagPrefix（半截进度），没有 extraDoneETagPrefix。此时若拿半截
	// 进度对应的 etag 做条件请求，包没变时服务端会回 304，于是**该生态被
	// 永久跳过**，剩下的数据再也补不齐 —— 表现为「npm 只有前 11 万条，
	// 后 12 万条永远不来」，而且没有任何报错。
	extraDoneETagPrefix = "osv_done:"
	// extraCycleDone 标记「上一轮已跑完全部生态」，下一轮据此重置轮次状态。
	extraCycleDone = "osv_cycle"
	// extraFailedIDs 记录解析失败的 entry 名。
	extraFailedIDs = "failed_ids"
	// extraFailedEcos 记录抓取失败的生态。
	extraFailedEcos = "failed_ecos"
	// extraSkippedCount 记录跳过的记录数。
	extraSkippedCount = "skipped_count"
)

// ecoPackage 是已下载的生态包。
type ecoPackage struct {
	// etag 是服务端返回的 ETag。
	etag string
	// body 是 zip 包体。
	body []byte
	// total 是包内 JSON 条目数。
	total int
}

// Adapter 是 OSV 生态包适配器。
type Adapter struct {
	// BaseURL 是生态包桶地址。
	BaseURL string
	// HTTP 是注入的 HTTP 客户端（nil 时新建带默认超时的客户端）。
	HTTP *http.Client
	// Ecosystems 是要同步的生态列表（基础生态名，小写）。
	Ecosystems []string
	// UserAgent 是请求 User-Agent。
	UserAgent string

	// windowSize 是单个窗口最多处理的 advisory 条数（0 表示用默认 windowEntries）。
	//
	// 做成字段是为了让测试能把窗口调小，验证「窗口之间不重不漏」。
	windowSize int

	// packages 缓存本次进程已下载的生态包。
	//
	// 为什么要缓存：生态包是全量快照，窗口之间靠 entry 序号续传，
	// 每轮重下 223MB 不可接受。缓存按生态键，轮次结束即释放。
	packages map[string]*ecoPackage
}

// New 构造 OSV 适配器。
func New(baseURL string, httpClient *http.Client, ecosystems []string, userAgent string) *Adapter {
	if strings.TrimSpace(baseURL) == "" {
		baseURL = DefaultBaseURL
	}
	if strings.TrimSpace(userAgent) == "" {
		userAgent = defaultUserAgent
	}
	return &Adapter{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTP:       httpClient,
		Ecosystems: NormalizeEcosystemList(ecosystems),
		UserAgent:  userAgent,
		windowSize: windowEntries,
		packages:   map[string]*ecoPackage{},
	}
}

// window 返回本适配器实际使用的窗口条数。
func (a *Adapter) window() int {
	if a.windowSize > 0 {
		return a.windowSize
	}
	return windowEntries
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

// Fetch 抓取一个窗口的 advisory。
//
// 窗口模型：整个 OSV 同步分成若干「轮次」，一轮走完全部生态；
// 每个生态内部再按 entry 序号切成若干窗口，每轮 Fetch 只交出一个窗口。
//
//   - 生态包未变化（HTTP 304）→ 整个生态跳过，直接进入下一个生态；
//   - 生态包抓取失败 → 记入游标的 etl.ExtraKeyErrors（管线据此把本次
//     同步标记为 failed），并继续处理后面的生态（不中断整批）。
//   - 一轮跑完后写入 osv_cycle 标记，下一轮据此清掉上一轮的错误信息，
//     免得「上一轮失败、本轮成功」仍被判成失败。
//
// ETag 有两个语义，必须分开存（见 extraETagPrefix / extraDoneETagPrefix）：
// 只有「已完整入库」的快照的 ETag 才允许拿去做 If-None-Match 条件请求。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	next := etl.Cursor{ETag: cur.ETag, Token: cur.Token, LastModified: cur.LastModified}
	next.Extra = map[string]string{}
	for k, v := range cur.Extra {
		next.Extra[k] = v
	}

	// 新一轮开始：清掉上一轮的轮次状态与错误信息，保留各生态的 ETag
	//（增量判断要靠它），并释放上一轮缓存的包体。
	if isTrue(next.Extra[extraCycleDone]) {
		delete(next.Extra, extraCycleDone)
		delete(next.Extra, extraEco)
		delete(next.Extra, extraEntry)
		delete(next.Extra, etl.ExtraKeyErrors)
		delete(next.Extra, extraFailedIDs)
		delete(next.Extra, extraFailedEcos)
		delete(next.Extra, extraSkippedCount)
		a.packages = map[string]*ecoPackage{}
	}

	ecos := a.Ecosystems
	if len(ecos) == 0 {
		next.Extra[extraCycleDone] = "true"
		delete(next.Extra, etl.ExtraKeyMore)
		return etl.Batch{Next: next}, nil
	}

	eco := strings.TrimSpace(next.Extra[extraEco])
	idx := indexOfString(ecos, eco)
	if idx < 0 {
		idx = 0
		eco = ecos[0]
	}
	start := atoiDefault(next.Extra[extraEntry], 0)

	pkg, notModified, err := a.packageFor(ctx, next, eco, start)
	if err != nil {
		// 生态包抓取失败：记录原因、跳过该生态，继续后面的生态。
		appendExtra(next.Extra, extraFailedEcos, eco)
		appendExtra(next.Extra, etl.ExtraKeyErrors,
			fmt.Sprintf("生态 %s 抓取失败：%v", eco, err))
		a.advance(&next, ecos, idx)
		return etl.Batch{Next: next}, nil
	}
	if notModified {
		// 包未变化：该生态没有新数据，直接进入下一个生态。
		//
		// 304 只可能发生在「用已完整入库的 ETag 做条件请求」时，
		// 所以这里把 done 的 ETag 同步到「当前处理的包」上，保持两者一致。
		if v := next.Extra[extraDoneETagPrefix+eco]; v != "" {
			next.Extra[extraETagPrefix+eco] = v
		}
		a.advance(&next, ecos, idx)
		return etl.Batch{Next: next}, nil
	}

	// 包内容相对游标里记录的 ETag 变了 → 之前的 entry 序号失效，从头开始。
	if pkg.etag != "" && pkg.etag != next.Extra[extraETagPrefix+eco] {
		start = 0
	}
	if pkg.etag != "" {
		next.Extra[extraETagPrefix+eco] = pkg.etag
	}

	records, failed, skipped, consumed, err := a.readWindow(pkg, eco, start)
	if err != nil {
		appendExtra(next.Extra, extraFailedEcos, eco)
		appendExtra(next.Extra, etl.ExtraKeyErrors,
			fmt.Sprintf("生态 %s 解析失败：%v", eco, err))
		a.advance(&next, ecos, idx)
		return etl.Batch{Next: next}, nil
	}

	if len(failed) > 0 {
		appendExtraList(next.Extra, extraFailedIDs, failed)
	}
	addExtraCount(next.Extra, extraSkippedCount, skipped)

	if consumed >= pkg.total {
		// 该生态已全部处理完：记下「已完整入库的这份快照」的 ETag。
		//
		// 只有到这一步才写 extraDoneETagPrefix —— 它是下一轮做条件请求
		// （If-None-Match）的唯一依据。半途而废的生态不写，下次仍会被
		// 完整重抓，不会被 304 永久跳过。
		if pkg.etag != "" {
			next.Extra[extraDoneETagPrefix+eco] = pkg.etag
		}
		a.advance(&next, ecos, idx)
		return etl.Batch{Records: records, Next: next}, nil
	}

	// 还有剩余 entry：记录进度，本窗口结束。
	next.Extra[extraEco] = eco
	next.Extra[extraEntry] = strconv.Itoa(consumed)
	next.Extra[etl.ExtraKeyMore] = "true"
	return etl.Batch{Records: records, Next: next}, nil
}

// advance 把游标推进到下一个生态；已经没有下一个生态时结束本轮。
func (a *Adapter) advance(next *etl.Cursor, ecos []string, idx int) {
	delete(next.Extra, extraEntry)
	// 当前生态处理完，它的包体这一轮不会再用到 —— 立刻释放。
	//
	// 六个生态的包加起来约 375MB（npm 214MB / Debian 90MB / PyPI 38MB …），
	// 全部留在内存里没必要：一个轮次里每个生态只访问一次。
	// ETag 已经写进游标，释放包体不影响下一轮的增量判断。
	if idx >= 0 && idx < len(ecos) {
		delete(a.packages, ecos[idx])
	}
	if idx+1 < len(ecos) {
		next.Extra[extraEco] = ecos[idx+1]
		next.Extra[etl.ExtraKeyMore] = "true"
		return
	}
	// 本轮跑完：打上标记，下一轮重新开始。
	delete(next.Extra, extraEco)
	next.Extra[extraCycleDone] = "true"
	delete(next.Extra, etl.ExtraKeyMore)
}

// packageFor 取得某生态的包体。
//
// 返回 notModified=true 表示服务端认为包未变化（304）。
//
// 条件请求用的 ETag 是 extraDoneETagPrefix（该生态**已完整入库**的那份
// 快照），不是 extraETagPrefix（当前正在处理的那份）。
//
// 理由：extraETagPrefix 记录的是「正在处理」的包，可能只处理了一半。
// 若拿它做条件请求，包没变时服务端回 304 → 该生态被永久跳过 → 剩下的
// 数据再也补不齐，且没有任何报错。
//
// 另外：续传（start>0）时**不能**做条件请求 —— 304 拿不到包体，等于
// 拿不到数据。
func (a *Adapter) packageFor(ctx context.Context, next etl.Cursor, eco string, start int) (*ecoPackage, bool, error) {
	curETag := next.Extra[extraETagPrefix+eco]
	doneETag := next.Extra[extraDoneETagPrefix+eco]

	if start > 0 {
		// 续传：优先用本进程缓存的包体（内容由 ETag 校验）。
		if pkg, ok := a.packages[eco]; ok && pkg.etag == curETag {
			return pkg, false, nil
		}
	}

	dir, _ := resolveEcosystem(eco)
	url := fmt.Sprintf("%s/%s/all.zip", a.BaseURL, dir)

	etag := ""
	if start == 0 {
		// 只有从头开始才做条件请求，且只用「已完整入库」的 ETag。
		etag = doneETag
	}
	body, respETag, notModified, err := a.download(ctx, url, etag)
	if err != nil {
		return nil, false, err
	}
	if notModified {
		return nil, true, nil
	}
	total, err := countJSONEntries(body)
	if err != nil {
		return nil, false, fmt.Errorf("打开生态包失败：%w", err)
	}
	pkg := &ecoPackage{etag: respETag, body: body, total: total}
	a.packages[eco] = pkg
	return pkg, false, nil
}

// readWindow 从包内第 start 条 entry 开始，读最多 windowEntries 条。
//
// 返回：记录、解析失败的 entry 名、跳过条数、已消费到的 entry 序号。
func (a *Adapter) readWindow(pkg *ecoPackage, eco string, start int) ([]domain.SourceRecord, []string, int, int, error) {
	zr, err := zip.NewReader(bytes.NewReader(pkg.body), int64(len(pkg.body)))
	if err != nil {
		return nil, nil, 0, start, err
	}

	var (
		records []domain.SourceRecord
		failed  []string
		skipped int
		// seen 是已遍历到的 JSON entry 序号（只数 JSON entry，与
		// countJSONEntries 的口径一致）。
		//
		// 这里必须单独用一个计数器，不能拿"已消费条数"兼用：
		// consumed 一开始就等于 start（表示"下一次从第 start 条开始处理"），
		// 如果拿它跟 start 比较（consumed < start），第一个 entry 就永远
		// 不会被跳过 —— 每个窗口都在重读前 windowEntries 条同样的
		// advisory（实测 npm 跑满 60000 条抓取，库里只有 5000 条不同的记录，
		// 后 55000 条全在覆盖前 5000 条）。
		seen = 0
	)
	for _, f := range zr.File {
		if !isJSONEntry(f) {
			continue
		}
		if seen < start {
			// 跳过本轮起点之前的 entry。
			seen++
			continue
		}
		if len(records) >= a.window() {
			break
		}
		seen++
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
	return records, failed, skipped, seen, nil
}

// download 下载生态包；命中 304 时返回 notModified=true。
func (a *Adapter) download(ctx context.Context, url, etag string) ([]byte, string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", false, err
	}
	req.Header.Set("User-Agent", a.UserAgent)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := a.client().Do(req)
	if err != nil {
		return nil, "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, "", true, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", false, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPackageBytes))
	if err != nil {
		return nil, "", false, err
	}
	return raw, strings.TrimSpace(resp.Header.Get("ETag")), false, nil
}

// countJSONEntries 统计包内 JSON 条目数。
func countJSONEntries(body []byte) (int, error) {
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range zr.File {
		if isJSONEntry(f) {
			n++
		}
	}
	return n, nil
}

// isJSONEntry 判断 zip 条目是不是 advisory JSON。
func isJSONEntry(f *zip.File) bool {
	if f.FileInfo().IsDir() {
		return false
	}
	return strings.HasSuffix(strings.ToLower(f.Name), ".json")
}

// isTrue 判断游标里的布尔标记。
func isTrue(v string) bool {
	return strings.EqualFold(strings.TrimSpace(v), "true")
}

// atoiDefault 解析整数，失败时返回默认值。
func atoiDefault(v string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

// indexOfString 查找字符串在列表中的下标，找不到返回 -1。
func indexOfString(list []string, v string) int {
	for i, s := range list {
		if s == v {
			return i
		}
	}
	return -1
}

// appendExtra 向游标追加一个去重后的字符串值（以 "；" 分隔）。
func appendExtra(extra map[string]string, key, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	cur := strings.TrimSpace(extra[key])
	if cur == "" {
		extra[key] = value
		return
	}
	extra[key] = cur + "；" + value
}

// appendExtraList 向游标追加一组字符串值。
func appendExtraList(extra map[string]string, key string, values []string) {
	for _, v := range values {
		appendExtra(extra, key, v)
	}
}

// addExtraCount 给游标里的计数键累加数值。
func addExtraCount(extra map[string]string, key string, n int) {
	if n == 0 {
		return
	}
	extra[key] = strconv.Itoa(atoiDefault(extra[key], 0) + n)
}
