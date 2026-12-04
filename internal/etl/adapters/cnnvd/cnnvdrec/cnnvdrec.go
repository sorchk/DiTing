// Package cnnvdrec 解析 CNNVD 官方 XML 包，产出归一化的 domain.SourceRecord。
//
// 本包刻意不依赖 internal/etl（与 internal/etl/adapters/cvelistv5/cverec 同构）：
// internal/etl 的 ImportXML 需要调用本包，若本包再反向 import etl 会构成循环依赖。
//
// 解析口径（官方 XML 真实样本尚未取得，全部按"键名健壮"原则实现）：
//   - 键名归一化：元素名/属性名统一转小写并去掉所有非字母数字字符后比较，
//     因此 cve-id / cveId / CVE_ID / cveid 视为同一个键；
//   - 每字段给候选名集合，多候选取第一个非空值；
//   - 未知元素、未知属性一律忽略，不报错；
//   - 缺编号（自身编号与 CVE 关联都取不到）的条目跳过，由调用方计入失败数；
//   - 危害等级中英文都能映射到领域取值（领域层 NormalizeSeverity 只认英文，
//     中文等级必须在本包内先映射）。
package cnnvdrec

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/diting/diting/internal/cvss"
	"github.com/diting/diting/internal/domain"
)

// Source 是 CNNVD 来源标识。
const Source = "cnnvd"

// cvePattern 匹配 CVE 编号（CVE-年份-序号）。
var cvePattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// ---------------------------------------------------------------------------
// 公开入口
// ---------------------------------------------------------------------------

// ParseXML 解析 CNNVD 官方 XML 包，返回归一化后的来源记录列表。
//
// 解析失败的整包 XML 返回错误；单条记录缺编号时跳过该条、不影响其它记录。
// 需要知道跳过了多少条时用 ParseXMLWithStats。
func ParseXML(r io.Reader) ([]domain.SourceRecord, error) {
	records, _, err := ParseXMLWithStats(r)
	return records, err
}

// ParseXMLWithStats 在 ParseXML 的基础上额外返回"因缺编号被跳过"的条目数。
//
// 解析是流式的：识别到记录元素（recordElementKeys 命中）时只解码这一棵子树，
// 解完立刻转成 SourceRecord 并释放；整包 XML 的元素树不会同时驻留内存。
// 只有"元素名完全未知"的兜底路径才会把候选子树暂存在内存里
// （真实 CNNVD 包走的是前者，兜底路径仅用于自造样本与未知命名）。
func ParseXMLWithStats(r io.Reader) ([]domain.SourceRecord, int, error) {
	if r == nil {
		return nil, 0, errors.New("CNNVD XML 输入为空")
	}
	dec := xml.NewDecoder(r)
	// 严格模式：非法 XML 直接报错（不静默吞掉），保证"坏包不落库"。
	// 实体表用 xml.HTMLEntity：官方 XML 里常见的 &nbsp; 在严格模式下会报错，
	// 放宽为 HTML 实体可避免整包因一个空白实体失败。
	dec.Strict = true
	dec.Entity = xml.HTMLEntity

	var records []domain.SourceRecord
	// pending 是"元素名未知、按编号键兜底识别"的候选子树。
	var pending []candidate
	named := 0
	skipped := 0
	// positions 是单调递增的文档位置计数，给每个元素标出开始/结束区间。
	positions := 0

	root := &node{name: "#root", key: "#root", attrMap: map[string]string{}}
	stack := []*node{root}
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, 0, fmt.Errorf("CNNVD XML 解析失败：%w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if recordElementKeys[normalizeKey(t.Name.Local)] {
				// 只解码这一条记录的子树。
				n := &node{}
				if err := n.unmarshal(dec, t); err != nil {
					return nil, 0, fmt.Errorf("CNNVD XML 解析失败：%w", err)
				}
				if rec, ok := buildRecord(n); ok {
					records = append(records, rec)
					named++
				} else {
					skipped++
				}
				continue
			}
			c := newNode(t)
			positions++
			c.order = positions
			attach(stack[len(stack)-1], c)
			stack = append(stack, c)
		case xml.EndElement:
			if len(stack) <= 1 {
				break
			}
			c := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			positions++
			c.last = positions
			if hasNumberKey(c) {
				// 兜底候选：记下区间并摘掉父链（避免整棵文档留在内存），
				// 嵌套关系等到最后统一按区间去重。
				pending = append(pending, candidate{n: c, order: c.order, last: c.last})
				removeChild(c.parent, c)
			}
		case xml.CharData:
			cur := stack[len(stack)-1]
			cur.text += string(t)
		}
	}

	// 有按元素名识别出的记录时，只用它们（与旧实现的"先按元素名、
	// 一个都没有才退化到编号键"口径一致）；否则用兜底候选。
	if named == 0 {
		for _, n := range outermostCandidates(pending) {
			if rec, ok := buildRecord(n); ok {
				records = append(records, rec)
			} else {
				skipped++
			}
		}
	}
	return records, skipped, nil
}

// ---------------------------------------------------------------------------
// XML 树
// ---------------------------------------------------------------------------

// node 是一个 XML 元素节点。
type node struct {
	name     string
	key      string // 归一化后的键名（小写 + 去非字母数字）
	attrs    []xmlAttr
	attrMap  map[string]string // 归一化属性名 → 属性值
	text     string
	children []*node
	// parent / order / last 只在流式解析期间使用：
	//   - parent 让兜底路径能把候选子树从父节点上摘下来，避免整份文档骨架驻留内存；
	//   - order / last 是该元素的"文档区间"（开始序号、结束序号），
	//     用于把嵌套候选去重成最外层一条（摘除动作会切断父链，不能靠父指针判断包含关系）。
	parent *node
	order  int
	last   int
}

// xmlAttr 是一个 XML 属性（保留原始名，便于把原文片段还原给下游回溯）。
type xmlAttr struct {
	name  string
	value string
}

// newNode 由起始元素构造节点，并归一化属性名。
func newNode(t xml.StartElement) *node {
	n := &node{
		name:    t.Name.Local,
		key:     normalizeKey(t.Name.Local),
		attrMap: map[string]string{},
	}
	for _, a := range t.Attr {
		value := strings.TrimSpace(a.Value)
		n.attrs = append(n.attrs, xmlAttr{name: a.Name.Local, value: value})
		n.attrMap[normalizeKey(a.Name.Local)] = value
	}
	return n
}

// attach 把子节点挂到父节点上，并记住父指针。
func attach(parent, child *node) {
	child.parent = parent
	parent.children = append(parent.children, child)
}

// removeChild 从父节点的子节点列表里摘除 child。
func removeChild(parent, child *node) {
	if parent == nil {
		return
	}
	for i, c := range parent.children {
		if c == child {
			parent.children = append(parent.children[:i], parent.children[i+1:]...)
			child.parent = nil
			return
		}
	}
}

// candidate 是兜底路径收集到的候选记录子树，带文档区间用于去重。
type candidate struct {
	n     *node
	order int
	last  int
}

// outermostCandidates 只保留最外层的候选，并按文档顺序返回。
//
// 一条记录往往同时满足"自身带编号键"和"它的某个子节点带编号键"，
// 不去重就会把同一条记录构建成多条 SourceRecord，导入时相互覆盖。
func outermostCandidates(cands []candidate) []*node {
	out := make([]*node, 0, len(cands))
	for i, a := range cands {
		nested := false
		for j, b := range cands {
			if i == j {
				continue
			}
			if a.order < b.order && b.last < a.last {
				nested = true
				break
			}
		}
		if !nested {
			out = append(out, a.n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].order < out[j].order })
	return out
}

// unmarshal 只解码 start 这一棵子树，解完立刻返回。
//
// 这是流式解析的关键：整包 XML 的元素树不会同时驻留内存，
// 任意时刻只有"当前这一条记录"的子树在内存里。
func (n *node) unmarshal(d *xml.Decoder, start xml.StartElement) error {
	*n = *newNode(start)
	stack := []*node{n}
	for {
		tok, err := d.Token()
		if err != nil {
			// 不在这里加"CNNVD XML 解析失败"前缀：调用方（ParseXMLWithStats）
			// 会统一包一层，这里再包就会得到重复的前缀。
			if errors.Is(err, io.EOF) {
				return fmt.Errorf("记录元素 %s 未闭合", start.Name.Local)
			}
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			c := newNode(t)
			attach(stack[len(stack)-1], c)
			stack = append(stack, c)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return nil
			}
		case xml.CharData:
			stack[len(stack)-1].text += string(t)
		}
	}
}

// normalizeKey 归一化元素名/属性名：转小写并去掉所有非字母数字字符。
//
// 保留 Unicode 字母数字：官方 XML 存在中文元素名，虽然无法与英文候选键匹配，
// 但至少不会因为归一化成空串而与空键混淆。
func normalizeKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// 记录识别
// ---------------------------------------------------------------------------

// recordElementKeys 是"一条漏洞记录"的元素名候选（归一化后）。
var recordElementKeys = map[string]bool{
	"vulnerability":     true,
	"vulnerabilityinfo": true,
	"vuln":              true,
	"vulninfo":          true,
	"vulnitem":          true,
	"vulrecord":         true,
	"flaw":              true,
	"flawinfo":          true,
	"record":            true,
	"row":               true,
	"entry":             true,
	"item":              true,
}

// numberKeyCandidates 是"条目自身编号"的候选键，分两档：
// 第一档是语义明确的编号键，第二档是 CVE 系键（仅当其取值不是 CVE 形态时才当编号用）。
var numberKeyCandidates = [][]string{
	{"vulnid", "vulnerabilityid", "cnnvdid", "flawid", "vulid", "vulnno", "vulnnum", "number", "serialnumber", "id"},
	{"cveid", "cve"},
}

// hasNumberKey 判断节点自身或其直接子节点/属性里是否出现编号候选键。
func hasNumberKey(n *node) bool {
	for _, tier := range numberKeyCandidates {
		for _, k := range tier {
			if _, ok := n.attrMap[k]; ok {
				return true
			}
			for _, c := range n.children {
				if c.key == k {
					return true
				}
			}
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// 字段候选键
// ---------------------------------------------------------------------------

var titleKeys = []string{"title", "vulnname", "vulnerabilityname", "vulntitle", "name"}

var descriptionKeys = []string{
	"description", "vulndescription", "desc", "detail", "details",
	"summary", "vulnsummary", "content",
}

var severityKeys = []string{
	"haseval", "hasevel", "harmlevel", "level", "severity",
	"cvsslevel", "risklevel", "dangerlevel", "grade",
}

var scoreKeys = []string{"cvssscore", "cvss3score", "cvssbasescore", "basescore", "score", "cvss"}

var vectorKeys = []string{"cvssvector", "cvss3vector", "cvssvectorstring", "vector", "vectorstring"}

var cveKeys = []string{
	"cveid", "cve", "cveids", "cveidlist", "cvelist", "cveref", "cveidstr", "cveidentifier",
}

var cweKeys = []string{"cweid", "cweids", "cweidlist", "cwe", "weaknessid"}

var publishedKeys = []string{
	"publishdate", "publishedate", "pubdate", "releaseDate", "releasedate",
	"reportdate", "discoverdate", "founddate", "date",
}

var modifiedKeys = []string{
	"updatedate", "modifydate", "lastmodified", "updatetime", "lastmodifydate",
}

var statusKeys = []string{"vulnstatus", "status", "state"}

var referenceKeys = []string{
	"url", "referenceurl", "refurl", "detailurl", "link", "reference",
}

// ---------------------------------------------------------------------------
// 记录构建
// ---------------------------------------------------------------------------

// buildRecord 把一个记录节点转成 domain.SourceRecord。
//
// 第二个返回值为 false 表示该条目缺编号（应跳过并计入失败数）。
func buildRecord(n *node) (domain.SourceRecord, bool) {
	affected, excluded := extractAffected(n)

	direct := flattenDirect(n)
	deep := flattenDeep(n, excluded)

	ownNumber := pickOwnNumber(direct, deep)
	cveIDs := pickCVEIDs(direct, deep)

	// 源内唯一键只能是条目自身的 CNNVD 编号。
	// 不能用"关联 CVE 顶替源内 ID"：那样两条不同 CNNVD 编号、同一 CVE 的记录
	// 会撞到同一个 (source, source_id) 唯一键，彼此互相覆盖。
	// 缺编号的条目直接跳过并计入失败数（见 ParseXMLWithStats）。
	if ownNumber == "" {
		return domain.SourceRecord{}, false
	}
	sourceID := ownNumber

	primaryCandidates := append([]string{}, cveIDs...)
	primaryCandidates = append(primaryCandidates, ownNumber)
	primary := domain.ChoosePrimaryID(primaryCandidates)
	if primary == "" {
		primary = sourceID
	}

	vuln := domain.Vulnerability{
		PrimaryID:   primary,
		Title:       firstValue(direct, deep, titleKeys),
		Description: firstValue(direct, deep, descriptionKeys),
		CWEIDs:      pickCWEIDs(direct, deep),
	}
	if ids := vuln.CWEIDs; len(ids) > 0 {
		vuln.VulnType = ids[0]
	}

	levelRaw := firstValue(direct, deep, severityKeys)
	vectorRaw := firstValue(direct, deep, vectorKeys)
	scoreRaw := firstValue(direct, deep, scoreKeys)

	score, hasScore := parseScore(scoreRaw)
	vector := strings.TrimSpace(vectorRaw)
	if vector == "" && looksLikeVector(scoreRaw) {
		// 官方 XML 偶尔把向量串直接放在分数字段里。
		vector = strings.TrimSpace(scoreRaw)
	}
	if vector != "" {
		if s, sev, err := cvss.ParseV3Vector(vector); err == nil {
			if !hasScore {
				score, hasScore = s, true
			}
			if levelRaw == "" && sev != "" {
				levelRaw = sev
			}
		}
	}
	if hasScore {
		v := score
		vuln.CVSSv3Score = &v
	}
	if vector != "" {
		vuln.CVSSv3Vector = vector
	}
	vuln.Severity = domain.Severity(mapSeverity(levelRaw, score, hasScore))
	if vuln.Severity == "" {
		vuln.Severity = domain.Severity(domain.NormalizeSeverity(""))
	}

	if t, ok := parseTime(firstValue(direct, deep, publishedKeys)); ok {
		vuln.PublishedAt = &t
	}
	if t, ok := parseTime(firstValue(direct, deep, modifiedKeys)); ok {
		vuln.ModifiedAt = &t
	}
	vuln.RefURLs = pickReferences(direct, deep)

	status := domain.Status(mapStatus(firstValue(direct, deep, statusKeys)))
	vuln.Status = status

	raw := buildRaw(n)

	return domain.SourceRecord{
		Source:         Source,
		SourceID:       sourceID,
		Raw:            raw,
		Vulnerability:  vuln,
		Affected:       affected,
		Status:         status,
		SourcePriority: domain.DefaultSourcePriority(Source),
	}, true
}

// pickOwnNumber 取条目自身编号（CNNVD 编号）。
//
// 取值形如 CVE-… 的一律视为"CVE 关联"而不是自身编号，
// 这样即使官方把两个字段都叫 cveid 也能区分开。
func pickOwnNumber(direct, deep map[string][]string) string {
	for _, tier := range numberKeyCandidates {
		for _, k := range tier {
			for _, v := range append(append([]string{}, direct[k]...), deep[k]...) {
				n := normalizeCNNVDNumber(v)
				if n != "" {
					return n
				}
			}
		}
	}
	return ""
}

// normalizeCNNVDNumber 归一化 CNNVD 编号；取值其实是 CVE 时返回空串。
func normalizeCNNVDNumber(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if cvePattern.MatchString(v) {
		return ""
	}
	upper := strings.ToUpper(v)
	switch {
	case strings.HasPrefix(upper, "CNNVD-"):
		return "CNNVD-" + strings.TrimSpace(v[len("CNNVD-"):])
	case strings.HasPrefix(upper, "CNVD-"):
		// 其它国内源的编号原样保留（不强行改写）。
		return upper[:5] + strings.TrimSpace(v[5:])
	default:
		return "CNNVD-" + v
	}
}

// pickCVEIDs 取条目关联的 CVE 编号（去重、保序）。
//
// 只认显式的 CVE 关联字段（cveKeys）。两点刻意不做：
//   - 不扫"编号"字段：那段逻辑靠"取值是否形如 CVE-…"来猜关联，
//     一旦官方把某个无关字段叫 id，就会把 CVE 误当关联；
//   - 不扫参考链接：链接里的 CVE 编号只应当出现在 ref_urls 里，
//     拿它当关联会把"某条 CNNVD 漏洞提到过另一个 CVE"错算成同一条漏洞。
func pickCVEIDs(direct, deep map[string][]string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		for _, m := range cvePattern.FindAllString(v, -1) {
			id := strings.ToUpper(m)
			if seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, k := range cveKeys {
		for _, v := range direct[k] {
			add(v)
		}
		for _, v := range deep[k] {
			add(v)
		}
	}
	return out
}

// pickCWEIDs 取 CWE 编号（去重、保序）。
func pickCWEIDs(direct, deep map[string][]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range cweKeys {
		for _, v := range append(append([]string{}, direct[k]...), deep[k]...) {
			for _, part := range strings.FieldsFunc(v, func(r rune) bool {
				return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
			}) {
				part = strings.TrimSpace(part)
				if part == "" || seen[part] {
					continue
				}
				seen[part] = true
				out = append(out, part)
			}
		}
	}
	return out
}

// pickReferences 取参考链接。
func pickReferences(direct, deep map[string][]string) []string {
	var out []string
	seen := map[string]bool{}
	for _, k := range referenceKeys {
		for _, v := range append(append([]string{}, direct[k]...), deep[k]...) {
			v = strings.TrimSpace(v)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// ---------------------------------------------------------------------------
// 危害等级
// ---------------------------------------------------------------------------

// mapSeverity 把源里的危害等级映射到领域取值。
//
// 中文等级（严重/高危/中危/低危）与英文等级（CRITICAL/HIGH/MEDIUM/LOW）都要能识别；
// 源里没给等级但给了 CVSS 分时按分数区间推导（CVSS v3.1 规范区间）。
func mapSeverity(raw string, score float64, hasScore bool) string {
	s := strings.TrimSpace(raw)
	if s != "" {
		switch s {
		case "严重", "超危", "极危", "致命":
			return string(domain.SeverityCritical)
		case "高危", "较高", "高":
			return string(domain.SeverityHigh)
		case "中危", "中":
			return string(domain.SeverityMedium)
		case "低危", "低":
			return string(domain.SeverityLow)
		}
		switch {
		case strings.Contains(s, "严重"), strings.Contains(s, "超危"), strings.Contains(s, "极危"):
			return string(domain.SeverityCritical)
		case strings.Contains(s, "高危"):
			return string(domain.SeverityHigh)
		case strings.Contains(s, "中危"):
			return string(domain.SeverityMedium)
		case strings.Contains(s, "低危"):
			return string(domain.SeverityLow)
		}
		if v := domain.NormalizeSeverity(s); v != string(domain.SeverityUnknown) {
			return v
		}
	}
	if hasScore {
		return domain.NormalizeSeverity(cvss.SeverityForScore(score))
	}
	return string(domain.NormalizeSeverity(s))
}

// mapStatus 把源里的状态映射到领域取值。
//
// 官方状态字段常带后缀说明（如"已撤回（厂商确认）"），
// 所以按关键词包含关系匹配，而不是要求整串相等。
func mapStatus(raw string) string {
	s := strings.TrimSpace(raw)
	switch {
	case strings.Contains(s, "撤回"), strings.Contains(s, "撤销"):
		return string(domain.StatusWithdrawn)
	case strings.Contains(s, "拒绝"), strings.Contains(s, "不予受理"):
		return string(domain.StatusRejected)
	}
	return domain.NormalizeStatus(s)
}

// ---------------------------------------------------------------------------
// 受影响产品
// ---------------------------------------------------------------------------

// productContainerKeys 是"受影响产品容器"的候选键。
var productContainerKeys = map[string]bool{
	"affectedproducts":    true,
	"affectedproductlist": true,
	"affectedlist":        true,
	"productlist":         true,
	"products":            true,
	"softwarelist":        true,
}

// productEntryKeys 是"单条受影响产品"的候选键。
var productEntryKeys = map[string]bool{
	"product":          true,
	"productname":      true,
	"software":         true,
	"softwarename":     true,
	"affectedproduct":  true,
	"affectedsoftware": true,
	"productitem":      true,
	"softwareitem":     true,
}

// productNameKeys 是产品名的候选键。
var productNameKeys = []string{"productname", "name", "product", "software", "softwarename", "productdisplay"}

// productVersionKeys 是版本串的候选键。
var productVersionKeys = []string{
	"version", "versions", "versionrange", "affectedversion", "affectedversions",
	"versionstring", "versionnum", "versionvalue", "ver",
}

// extractAffected 提取受影响产品，并返回"产品区"的节点集合（供记录级扁平化时排除）。
func extractAffected(rec *node) ([]domain.AffectedProduct, map[*node]bool) {
	excluded := map[*node]bool{}
	containers := findContainers(rec, excluded)

	var out []domain.AffectedProduct
	seen := map[string]bool{}
	for _, c := range containers {
		for _, e := range productEntries(c) {
			name, version := productNameVersion(e)
			if version == "" {
				// 版本串写在条目之外（与条目同级）时的兜底：
				// 先看容器同级，再看记录同级。
				version = firstValue(flattenDirect(c), nil, productVersionKeys)
			}
			if version == "" {
				version = firstValue(flattenDirect(rec), nil, productVersionKeys)
			}
			if strings.TrimSpace(name) == "" {
				continue
			}
			p := domain.AffectedProduct{
				Source:          Source,
				Vendor:          "",
				Product:         domain.NormalizeProduct(name),
				ProductDisplay:  strings.TrimSpace(name),
				RangeKind:       string(domain.RangeKindUnknown),
				VersionRangeRaw: strings.TrimSpace(version),
			}
			p = domain.EnsureVersionRangeRaw(p)
			key := p.Vendor + "|" + p.Product + "|" + p.VersionRangeRaw
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, p)
		}
	}
	return out, excluded
}

// findContainers 找出受影响产品容器；找不到时把记录自身当作容器。
func findContainers(rec *node, excluded map[*node]bool) []*node {
	var containers []*node
	var walk func(n *node)
	walk = func(n *node) {
		for _, c := range n.children {
			if productContainerKeys[c.key] {
				containers = append(containers, c)
				markNode(c, excluded)
				continue
			}
			walk(c)
		}
	}
	walk(rec)
	if len(containers) == 0 {
		// 产品信息直接挂在记录下的形态：记录自身当容器。
		containers = []*node{rec}
		for _, e := range productEntries(rec) {
			markNode(e, excluded)
		}
	}
	return containers
}

// productEntries 取出容器下的产品条目。
//
// 条目取容器下**最外层**的条目元素（不再下钻）：条目内部同时可能带
// 产品名与版本串（<product><productName/><version/></product>），
// 下钻到叶子会丢掉同级的版本串。
func productEntries(n *node) []*node {
	var out []*node
	for _, c := range n.children {
		if !productEntryKeys[c.key] {
			continue
		}
		out = append(out, c)
	}
	return out
}

// productNameVersion 取产品名与版本串。
func productNameVersion(e *node) (string, string) {
	if len(e.children) == 0 {
		name := strings.TrimSpace(e.text)
		if name == "" {
			name = firstAttr(e, productNameKeys)
		}
		return name, ""
	}
	flat := flattenDirect(e)
	deep := flattenDeep(e, nil)
	name := firstValue(flat, deep, productNameKeys)
	if name == "" {
		name = firstAttr(e, productNameKeys)
	}
	version := firstValue(flat, deep, productVersionKeys)
	return name, version
}

// firstAttr 取节点自身属性里第一个非空的候选值。
func firstAttr(n *node, keys []string) string {
	for _, k := range keys {
		if v, ok := n.attrMap[k]; ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// markSubtree 把子树里的节点标记进排除集合。
func markSubtree(n *node, set map[*node]bool) {
	for _, c := range n.children {
		set[c] = true
		markSubtree(c, set)
	}
}

// markNode 把节点自身及其子树标记进排除集合。
func markNode(n *node, set map[*node]bool) {
	set[n] = true
	markSubtree(n, set)
}

// ---------------------------------------------------------------------------
// 取值辅助
// ---------------------------------------------------------------------------

// flattenDirect 只扁平化节点的直接子节点（叶子文本 + 全部属性）。
func flattenDirect(n *node) map[string][]string {
	out := map[string][]string{}
	addAttrs(out, n)
	for _, c := range n.children {
		if len(c.children) == 0 {
			if v := strings.TrimSpace(c.text); v != "" {
				out[c.key] = append(out[c.key], v)
			}
		}
		addAttrs(out, c)
	}
	return out
}

// flattenDeep 扁平化整棵子树（跳过 exclude 里的节点）。
func flattenDeep(n *node, exclude map[*node]bool) map[string][]string {
	out := map[string][]string{}
	addAttrs(out, n)
	var walk func(x *node)
	walk = func(x *node) {
		for _, c := range x.children {
			if exclude[c] {
				continue
			}
			if len(c.children) == 0 {
				if v := strings.TrimSpace(c.text); v != "" {
					out[c.key] = append(out[c.key], v)
				}
			} else {
				walk(c)
			}
			addAttrs(out, c)
		}
	}
	walk(n)
	return out
}

// addAttrs 把节点属性并入扁平表。
func addAttrs(out map[string][]string, n *node) {
	for _, a := range n.attrs {
		if a.value == "" {
			continue
		}
		k := normalizeKey(a.name)
		out[k] = append(out[k], a.value)
	}
}

// firstValue 按候选键顺序取第一个非空值：先直接子节点，再深层子树。
func firstValue(direct, deep map[string][]string, keys []string) string {
	for _, k := range keys {
		for _, v := range direct[k] {
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	if deep == nil {
		return ""
	}
	for _, k := range keys {
		for _, v := range deep[k] {
			if strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// parseScore 解析分数字段。
func parseScore(raw string) (float64, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, false
	}
	return f, true
}

// looksLikeVector 判断字符串是否是 CVSS 向量串。
func looksLikeVector(s string) bool {
	return strings.Contains(strings.ToUpper(strings.TrimSpace(s)), "CVSS:")
}

// timeLayouts 是时间字段的候选格式。
var timeLayouts = []string{
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05",
	"2006-01-02 15:04",
	"2006-01-02",
	"2006/01/02 15:04:05",
	"2006/01/02",
	time.RFC3339,
}

// parseTime 解析时间字段。
func parseTime(raw string) (time.Time, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return time.Time{}, false
	}
	for _, layout := range timeLayouts {
		if t, err := time.Parse(layout, v); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// ---------------------------------------------------------------------------
// 原文快照
// ---------------------------------------------------------------------------

// buildRaw 把记录子树还原成 XML 片段，包成 JSON 存进 vulnerability_sources.raw。
func buildRaw(n *node) json.RawMessage {
	payload := map[string]string{
		"source": Source,
		"xml":    encodeXML(n),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return json.RawMessage("{}")
	}
	return raw
}

// encodeXML 把节点树还原成 XML 片段。
func encodeXML(n *node) string {
	var b strings.Builder
	b.WriteString("<" + n.name)
	attrs := append([]xmlAttr{}, n.attrs...)
	sort.SliceStable(attrs, func(i, j int) bool { return attrs[i].name < attrs[j].name })
	for _, a := range attrs {
		b.WriteString(" " + a.name + "=\"" + escapeXML(a.value) + "\"")
	}
	if len(n.children) == 0 && strings.TrimSpace(n.text) == "" {
		b.WriteString("/>")
		return b.String()
	}
	b.WriteString(">")
	if len(n.children) == 0 {
		b.WriteString(escapeXML(strings.TrimSpace(n.text)))
	}
	for _, c := range n.children {
		b.WriteString(encodeXML(c))
	}
	b.WriteString("</" + n.name + ">")
	return b.String()
}

// escapeXML 转义 XML 文本里的特殊字符。
func escapeXML(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
