package cvelistv5

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/diting/diting/internal/etl"
)

// ---------------------------------------------------------------------------
// 上游增量清单（cves/deltaLog.json）的真实结构
// ---------------------------------------------------------------------------
//
// 2026-12-04 上游实测（控制器 curl 验证，见计划附录 A.1/A.1.1）：
//
//   - 顶层是 **JSON 数组**（实测 3694 个批次），不是带信封的对象；
//   - 数组元素是一个批次对象：
//     {"fetchTime":"…","numberOfChanges":19,"new":[…],"updated":[…],"error":[]}
//   - 条目对象：
//     {"cveId":"CVE-2026-120376",
//      "cveOrgLink":"https://www.cve.org/CVERecord?id=CVE-2026-120376",
//      "githubLink":"https://raw.githubusercontent.com/…/CVE-2026-120376.json",
//      "dateUpdated":"2026-12-04T08:28:44.538Z"}
//
// 原计划写的 deltaLog.json / deltaLog_prev.json 在真实上游全部 404，
// 顶层结构也不是信封对象 —— 这里按实测形状实现，并用 fixture 契约测试锁住。

// deltaBatch 是增量清单里的一个批次。
type deltaBatch struct {
	// FetchTime 是本批次的抓取时间。
	FetchTime string `json:"fetchTime"`
	// NumberOfChanges 是本批次的变更条数。
	NumberOfChanges int `json:"numberOfChanges"`
	// New 是本批次新增的条目。
	New []deltaEntry `json:"new"`
	// Updated 是本批次更新的条目。
	Updated []deltaEntry `json:"updated"`
	// Error 是本批次的错误条目（上游恒为空数组）。
	Error []any `json:"error"`
}

// deltaEntry 是增量清单里的一个条目。
type deltaEntry struct {
	// CVEID 是 CVE 编号。
	CVEID string `json:"cveId"`
	// CVEOrgLink 是 cve.org 上的记录页地址。
	CVEOrgLink string `json:"cveOrgLink"`
	// GitHubLink 是该 CVE 记录在 raw.githubusercontent.com 上的直链。
	//
	// 取记录 URL **必须**用它，不得自行拼 cves/<年份>/<编号>/ 路径
	// （上游目录规则与编号末位有关，自拼会 404）。
	GitHubLink string `json:"githubLink"`
	// DateUpdated 是条目更新时间，也是增量水位线的依据。
	DateUpdated string `json:"dateUpdated"`
}

// parseManifest 解析增量清单正文，返回批次列表。
//
// 顶层必须是 JSON 数组：解析成对象/其它形状会直接报错，
// 避免"结构不认识就当空清单"导致静默漏抓。
func parseManifest(body []byte) ([]deltaBatch, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return nil, fmt.Errorf("增量清单为空：上游 %s 返回了空响应", manifestPath)
	}
	if trimmed == "null" {
		return nil, fmt.Errorf("增量清单顶层不是 JSON 数组：上游返回了 null")
	}
	var batches []deltaBatch
	if err := json.Unmarshal(body, &batches); err != nil {
		return nil, fmt.Errorf("增量清单顶层不是 JSON 数组（上游实测为数组）：%w", err)
	}
	return batches, nil
}

// flattenEntries 把清单展平成条目列表（先 new 后 updated），
// 并按 CVE ID 去重。
//
// 去重口径：同一个 CVE ID 可能在多个批次里出现（先 new 后 updated）。
// 保留 dateUpdated 最新的那一条；dateUpdated 相同则优先保留带 githubLink 的，
// 保证后续一定能取到记录。
func flattenEntries(batches []deltaBatch) []deltaEntry {
	out := make([]deltaEntry, 0, len(batches)*8)
	index := make(map[string]int, len(batches)*8)
	for _, b := range batches {
		for _, group := range [][]deltaEntry{b.New, b.Updated} {
			for _, e := range group {
				id := normalizeCVEID(e.CVEID)
				if id == "" {
					continue
				}
				e.CVEID = id
				pos, ok := index[id]
				if !ok {
					index[id] = len(out)
					out = append(out, e)
					continue
				}
				if preferEntry(e, out[pos]) {
					out[pos] = e
				}
			}
		}
	}
	return out
}

// preferEntry 判断候选条目 e 是否比已有条目 keep 更值得保留。
func preferEntry(e, keep deltaEntry) bool {
	et, eok := parseTime(e.DateUpdated)
	kt, kok := parseTime(keep.DateUpdated)
	switch {
	case eok && !kok:
		return true
	case !eok && kok:
		return false
	case eok && kok && et.After(kt):
		return true
	}
	// 时间相同（或都缺失）时优先保留带 githubLink 的条目。
	return strings.TrimSpace(e.GitHubLink) != "" && strings.TrimSpace(keep.GitHubLink) == ""
}

// selectEntries 按水位线筛选本轮要处理的条目。
//
// 水位线语义（计划 Task 7 强制约束 4）：
//   - 零水位线（首次同步）⇒ 取窗口内**全部**条目（上游没有"上一周期清单"，
//     差集模型不成立）；
//   - 非零水位线 ⇒ 取 dateUpdated **>=** 水位线的条目（**含等号**：
//     同毫秒时间戳会成片出现，漏掉等号就是漏抓）；
//   - dateUpdated 缺失或无法解析的条目一律保留（无法证明它比水位线旧）。
func selectEntries(entries []deltaEntry, watermark time.Time) []deltaEntry {
	out := make([]deltaEntry, 0, len(entries))
	for _, e := range entries {
		if watermark.IsZero() {
			out = append(out, e)
			continue
		}
		t, ok := parseTime(e.DateUpdated)
		if !ok {
			// 时间戳不可用：保守取，避免漏抓。
			out = append(out, e)
			continue
		}
		if !t.Before(watermark) {
			out = append(out, e)
		}
	}
	sortEntries(out)
	return out
}

// sortEntries 按 (dateUpdated, cveId) 排序，保证同一批输入的输出顺序稳定。
func sortEntries(entries []deltaEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		ti, iok := parseTime(entries[i].DateUpdated)
		tj, jok := parseTime(entries[j].DateUpdated)
		switch {
		case iok && jok && !ti.Equal(tj):
			return ti.Before(tj)
		case iok != jok:
			return iok
		}
		return entries[i].CVEID < entries[j].CVEID
	})
}

// mergeEntries 把 extra 里的条目并入 base（按 CVE ID 去重，保留先出现的）。
func mergeEntries(base, extra []deltaEntry) []deltaEntry {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]deltaEntry, 0, len(base)+len(extra))
	for _, e := range base {
		id := normalizeCVEID(e.CVEID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		e.CVEID = id
		out = append(out, e)
	}
	for _, e := range extra {
		id := normalizeCVEID(e.CVEID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		e.CVEID = id
		out = append(out, e)
	}
	sortEntries(out)
	return out
}

// maxEntryTime 返回条目集合里最大的 dateUpdated。
//
// 水位线推进就用它 —— **不得**抬到 max+ε（抬高等于跳过边界条目）。
func maxEntryTime(entries []deltaEntry) time.Time {
	var newest time.Time
	for _, e := range entries {
		t, ok := parseTime(e.DateUpdated)
		if ok && t.After(newest) {
			newest = t
		}
	}
	return newest
}

// ---------------------------------------------------------------------------
// 游标扩展字段
// ---------------------------------------------------------------------------

const (
	// extraPendingIDs 保存本轮选取的变更 ID 集合（JSON 数组）。
	//
	// 增量清单命中 304（内容未变）时不会返回正文，适配器靠这个集合
	// 继续处理上一轮的变更条目 —— **必须保留，不得清空**。
	extraPendingIDs = "pending_ids"
	// extraPendingEntries 保存与 extraPendingIDs 同序的条目详情
	// （含 githubLink 与 dateUpdated），供 304 分支直接取记录 URL。
	extraPendingEntries = "pending_entries"
	// extraFailedIDs 保存本轮获取/解析失败的 CVE ID（JSON 数组），下轮重试。
	extraFailedIDs = "failed_ids"
	// extraFailedEntries 保存失败条目的详情（含 githubLink），下轮重试时复用 URL。
	extraFailedEntries = "failed_entries"
	// extraSkippedCount 保存本轮跳过的条数，交给入库层记入 sync_runs.failed。
	extraSkippedCount = "skipped_count"
)

// pendingEntry 是游标里持久化的条目详情。
type pendingEntry struct {
	// CVEID 是 CVE 编号。
	CVEID string `json:"cveId"`
	// GitHubLink 是记录直链。
	GitHubLink string `json:"githubLink"`
	// DateUpdated 是条目更新时间。
	DateUpdated string `json:"dateUpdated"`
}

// toPending 把 deltaEntry 转成可持久化的 pendingEntry。
func toPending(e deltaEntry) pendingEntry {
	return pendingEntry{
		CVEID:       normalizeCVEID(e.CVEID),
		GitHubLink:  strings.TrimSpace(e.GitHubLink),
		DateUpdated: strings.TrimSpace(e.DateUpdated),
	}
}

// fromPending 把 pendingEntry 转回 deltaEntry。
func fromPending(p pendingEntry) deltaEntry {
	return deltaEntry{
		CVEID:       normalizeCVEID(p.CVEID),
		GitHubLink:  strings.TrimSpace(p.GitHubLink),
		DateUpdated: strings.TrimSpace(p.DateUpdated),
	}
}

// encodeIDs 把 ID 列表编码成 JSON 数组字符串（空列表编码成空串）。
func encodeIDs(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	out := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = normalizeCVEID(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return ""
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(raw)
}

// decodeIDs 解析 JSON 数组字符串；解析失败返回空列表（损坏的游标不该阻断同步）。
func decodeIDs(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil
	}
	res := make([]string, 0, len(out))
	for _, id := range out {
		if id = normalizeCVEID(id); id != "" {
			res = append(res, id)
		}
	}
	return res
}

// encodeEntries 把条目详情列表编码成 JSON 数组字符串。
func encodeEntries(entries []deltaEntry) string {
	if len(entries) == 0 {
		return ""
	}
	out := make([]pendingEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, toPending(e))
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(raw)
}

// decodeEntries 解析条目详情 JSON 数组字符串；解析失败返回空列表。
func decodeEntries(s string) []deltaEntry {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []pendingEntry
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil
	}
	res := make([]deltaEntry, 0, len(out))
	for _, p := range out {
		e := fromPending(p)
		if e.CVEID == "" {
			continue
		}
		res = append(res, e)
	}
	return res
}

// mergeExtra 复制游标的扩展字段作为下一轮扩展字段的基底。
//
// 口径：**只合并，不整体覆盖清空** —— 上游 304 时没有新清单，
// 上一轮留下的 pending 集合必须原样保留，否则稳态下每轮都要重抓全部条目。
func mergeExtra(cur etl.Cursor) map[string]string {
	out := make(map[string]string, len(cur.Extra)+4)
	for k, v := range cur.Extra {
		out[k] = v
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
