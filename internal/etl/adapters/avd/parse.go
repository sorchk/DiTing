package avd

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/diting/diting/internal/cvss"
	"github.com/diting/diting/internal/domain"
)

// 列语义：按表头文字识别每一列是什么。
const (
	colUnknown = iota
	// colID 是编号列（nvd/list 里是 CVE 编号，nonvd/list 里是 AVD 编号）。
	colID
	// colTitle 是漏洞名称列。
	colTitle
	// colCWE 是漏洞类型（CWE）列。
	colCWE
	// colDate 是披露时间列。
	colDate
	// colCVE 是关联 CVE 列（首页有，两个列表页没有）。
	colCVE
	// colScore 是 CVSS 评分列（nvd/list 有）。
	colScore
	// colStatus 是漏洞状态列（nonvd/list 有：PoC 等）。
	colStatus
)

// listPage 是一页列表的解析结果。
type listPage struct {
	// Records 是这一页的漏洞记录。
	Records []domain.SourceRecord
	// Page 是页码（由调用方填）。
	Page int
	// TotalPages 是站点自报的总页数（0 表示页面里没读到）。
	TotalPages int
	// TotalRecords 是站点自报的总记录数（0 表示页面里没读到）。
	TotalRecords int
}

// 列表页解析用的正则。
var (
	// rowPattern 匹配一个表格行。
	rowPattern = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	// cellPattern 匹配行内的一个单元格（表头 th 与数据 td 都算）。
	cellPattern = regexp.MustCompile(`(?is)<t[dh][^>]*>(.*?)</t[dh]>`)
	// thPattern 判断一行是不是表头行。
	thPattern = regexp.MustCompile(`(?is)<th[^>]*>`)
	// linkPattern 匹配详情页链接（AVD 编号）。
	linkPattern = regexp.MustCompile(`/detail\?id=(AVD-\d{4}-\d+)`)
	// cvePattern 匹配 CVE 编号。
	cvePattern = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	// cwePattern 匹配 CWE 编号。
	cwePattern = regexp.MustCompile(`CWE-\d+`)
	// datePattern 匹配披露日期。
	datePattern = regexp.MustCompile(`\d{4}-\d{2}-\d{2}`)
	// scorePattern 匹配 CVSS 评分（形如 7.0 / 10）。
	scorePattern = regexp.MustCompile(`^\d{1,2}(?:\.\d)?$`)
	// tagPattern 匹配 HTML 标签（用于剥掉标签取纯文本）。
	tagPattern = regexp.MustCompile(`(?s)<[^>]*>`)
	// pageInfoPattern 匹配页面底部的分页信息（第 N 页 / M 页）。
	pageInfoPattern = regexp.MustCompile(`第\s*(\d+)\s*页\s*/\s*([\d,]+)\s*页`)
	// totalInfoPattern 匹配页面底部的总记录数（总计 K 条记录）。
	totalInfoPattern = regexp.MustCompile(`总计\s*([\d,]+)\s*条记录`)
	// challengePattern 匹配风控挑战页的特征（真实列表页里不会出现）。
	challengePattern = regexp.MustCompile(`(?is)id="renderData"|var GH=\[`)
)

// isChallengePage 判断响应是不是阿里云风控挑战页（而不是真实列表页）。
func isChallengePage(body []byte) bool {
	return challengePattern.Match(body)
}

// parseListPage 解析列表页 HTML，返回归一化后的来源记录。
//
// 解析按「表头 → 行 → 单元格」进行：先读表头认出每一列是什么
// （编号 / 名称 / CWE / 披露时间 / 关联 CVE / CVSS 评分 / 状态），
// 再逐行取值。认表头而不是写死列序，是因为站点的两个列表列并不一样：
// nvd/list 末列是 CVSS 评分，nonvd/list 末列是漏洞状态。
func parseListPage(page []byte, baseURL string) (listPage, error) {
	out := listPage{}

	if m := pageInfoPattern.FindSubmatch(page); m != nil {
		out.TotalPages = atoiOrZero(string(m[2]))
	}
	if m := totalInfoPattern.FindSubmatch(page); m != nil {
		out.TotalRecords = atoiOrZero(string(m[1]))
	}

	rows := rowPattern.FindAllSubmatch(page, -1)
	if len(rows) == 0 {
		return out, nil
	}

	cols := defaultColumns()
	seen := make(map[string]struct{}, len(rows))

	for _, row := range rows {
		rowHTML := row[1]
		if thPattern.Match(rowHTML) {
			if parsed := parseHeader(rowHTML); len(parsed) > 0 {
				cols = parsed
			}
			continue
		}

		cells := cellPattern.FindAllSubmatch(rowHTML, -1)
		if len(cells) < 2 {
			continue
		}
		link := linkPattern.FindSubmatch(rowHTML)
		if link == nil {
			continue
		}
		avdID := string(link[1])
		if _, dup := seen[avdID]; dup {
			// 同一页里可能出现重复行，按 AVD 编号去重。
			continue
		}
		seen[avdID] = struct{}{}

		rec := buildRecord(avdID, cells, cols, rowHTML, baseURL)
		out.Records = append(out.Records, rec)
	}
	return out, nil
}

// defaultColumns 是没有表头时的兜底列序（第 1、2、3、4、5 列）。
func defaultColumns() map[int]int {
	return map[int]int{
		0: colID,
		1: colTitle,
		2: colCWE,
		3: colDate,
		4: colCVE,
	}
}

// parseHeader 按表头文字认出每一列的语义。
func parseHeader(rowHTML []byte) map[int]int {
	cols := map[int]int{}
	cells := cellPattern.FindAllSubmatch(rowHTML, -1)
	for i, cell := range cells {
		text := textOf(cell[1])
		switch {
		case strings.Contains(text, "编号"):
			cols[i] = colID
		case strings.Contains(text, "漏洞名称"), strings.Contains(text, "名称"):
			cols[i] = colTitle
		case strings.Contains(text, "CWE"), strings.Contains(text, "类型"):
			cols[i] = colCWE
		case strings.Contains(text, "披露"), strings.Contains(text, "时间"):
			cols[i] = colDate
		case strings.Contains(text, "CVE"):
			cols[i] = colCVE
		case strings.Contains(text, "CVSS"), strings.Contains(text, "评分"):
			cols[i] = colScore
		case strings.Contains(text, "状态"):
			cols[i] = colStatus
		}
	}
	return cols
}

// buildRecord 把一行拼成一条来源记录。
func buildRecord(avdID string, cells [][][]byte, cols map[int]int, rowHTML []byte, baseURL string) domain.SourceRecord {
	rec := domain.SourceRecord{
		Source:   SourceName,
		SourceID: avdID,
	}

	_, idText := pickCell(cells, cols, colID)
	_, titleText := pickCell(cells, cols, colTitle)
	if strings.TrimSpace(titleText) == "" && len(cells) > 1 {
		titleText = textOf(cells[1][1])
	}
	rec.Vulnerability.Title = meaningfulText(titleText)

	// CWE
	if _, cweText := pickCell(cells, cols, colCWE); cweText != "" {
		if m := cwePattern.FindString(cweText); m != "" {
			rec.Vulnerability.CWEIDs = []string{m}
			rec.Vulnerability.VulnType = m
		}
	}

	// 披露时间
	if _, dateText := pickCell(cells, cols, colDate); dateText != "" {
		if m := datePattern.FindString(dateText); m != "" {
			if ts, err := time.Parse("2006-01-02", m); err == nil {
				rec.Vulnerability.PublishedAt = &ts
			}
		}
	}

	// 关联 CVE：按可信度依次找——编号列（nvd/list 的 CVE 编号列）、
	// 关联 CVE 列、标题（nonvd/list 的「重复咨询：… CVE-2026-xxxxxx」）、整行原文。
	cveID, cveSource := "", ""
	if m := cvePattern.FindString(idText); m != "" {
		cveID, cveSource = m, "id"
	}
	if cveID == "" {
		cveRaw, cveText := pickCell(cells, cols, colCVE)
		if m := cvePattern.FindString(cveRaw); m != "" {
			cveID, cveSource = m, "column"
		} else if m := cvePattern.FindString(cveText); m != "" {
			cveID, cveSource = m, "column"
		}
	}
	if cveID == "" {
		if m := cvePattern.FindString(rec.Vulnerability.Title); m != "" {
			cveID, cveSource = m, "title"
		}
	}
	if cveID == "" {
		// 兜底：整行**纯文本**（不是原始 HTML）。
		// 链接 href 与 tooltip 属性里出现的 CVE 未必是这条漏洞的编号，
		// 拿它们做主编号会造成跨源误合并——比漏关联危险得多。
		if m := cvePattern.FindString(rowCellText(cells)); m != "" {
			cveID, cveSource = m, "row"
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

	// CVSS 评分（nvd/list 末列）
	scoreText := ""
	if _, s := pickCell(cells, cols, colScore); s != "" {
		scoreText = meaningfulText(s)
	}
	if scoreText != "" && scorePattern.MatchString(scoreText) {
		if score, err := strconv.ParseFloat(scoreText, 64); err == nil {
			rec.Vulnerability.CVSSv3Score = &score
			rec.Vulnerability.Severity = domain.Severity(cvss.SeverityForScore(score))
		}
	}

	// 漏洞状态（nonvd/list 末列：PoC 等），只留作原始信息，不映射成漏洞状态。
	statusText := ""
	if _, s := pickCell(cells, cols, colStatus); s != "" {
		statusText = meaningfulText(s)
	}

	detailURL := baseURL + "/detail?id=" + avdID
	rec.Vulnerability.RefURLs = []string{detailURL}

	raw, err := json.Marshal(map[string]any{
		"avd_id":     avdID,
		"id_text":    strings.TrimSpace(idText),
		"title":      rec.Vulnerability.Title,
		"cve":        cveID,
		"cve_source": cveSource,
		"cwe":        firstOrEmpty(rec.Vulnerability.CWEIDs),
		"cvss":       scoreText,
		"status":     statusText,
		"detail_url": detailURL,
	})
	if err != nil {
		// 原始记录序列化失败不影响入库（Raw 只是留痕），这里留空即可。
		raw = nil
	}
	rec.Raw = raw

	return rec
}

// rowCellText 把整行各单元格的纯文本拼起来（剥掉标签）。
//
// 用于 CVE 兜底匹配：只看正文文字，链接地址与提示气泡里的编号不算数。
func rowCellText(cells [][][]byte) string {
	parts := make([]string, 0, len(cells))
	for _, cell := range cells {
		if len(cell) < 2 {
			continue
		}
		parts = append(parts, textOf(cell[1]))
	}
	return strings.Join(parts, " ")
}

// pickCell 按列语义取出单元格的原始 HTML 与纯文本（没有对应列时返回空串）。
func pickCell(cells [][][]byte, cols map[int]int, kind int) (string, string) {
	for i, cell := range cells {
		if cols[i] != kind {
			continue
		}
		return string(cell[1]), textOf(cell[1])
	}
	return "", ""
}

// meaningfulText 把占位文本（N/A、暂无、- 等）当成空值。
func meaningfulText(s string) string {
	v := strings.TrimSpace(s)
	switch strings.ToUpper(v) {
	case "", "N/A", "NA", "-", "--", "—", "暂无", "无":
		return ""
	}
	return v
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

// atoiOrZero 解析数字，失败返回 0（并去掉千分位逗号）。
func atoiOrZero(s string) int {
	s = strings.ReplaceAll(strings.TrimSpace(s), ",", "")
	if s == "" {
		return 0
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}
