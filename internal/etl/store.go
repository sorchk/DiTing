package etl

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
)

// snapshotVersion 是归一化快照的格式版本。
//
// 快照是"来源记录归一化之后"的显式结构体（不修改 domain.SourceRecord，
// 因此不给 domain 类型加 json tag）。结构发生不兼容变更时必须递增版本号，
// 以便后续能识别旧版本快照。
const snapshotVersion = 1

// ErrEmptyPrimaryID 表示来源记录没有任何可用的主键候选。
//
// 该记录必须被跳过：vulnerabilities.primary_id 是 NOT NULL UNIQUE，
// 插入空串既违反语义，也会抢占唯一键。
var ErrEmptyPrimaryID = errors.New("empty primary_id")

// ErrEmptySourceID 表示来源记录缺少源内 ID。
//
// 唯一键 UNIQUE (source, source_id) 决定了空串同样只能对应一条明细行，
// 继续写入会让后到的记录覆盖别的漏洞的明细，因此按失败处理。
var ErrEmptySourceID = errors.New("empty source_id")

// ---------------------------------------------------------------------------
// 归一化快照 DTO
// ---------------------------------------------------------------------------

// sourceSnapshot 是写入 vulnerability_sources.normalized 的归一化快照。
//
// 所有 status / severity / source / vendor / product 取值都在构造时
// 经 domain.Normalize* 归一为小写规范值，与数据库 CHECK 约束口径一致。
type sourceSnapshot struct {
	// Version 快照格式版本。
	Version int `json:"version"`
	// Source 归一化来源标识。
	Source string `json:"source"`
	// SourceID 源内 ID。
	SourceID string `json:"source_id"`
	// Status 该记录的有效状态（已归一化；未声明时为空串）。
	Status string `json:"status"`
	// Vulnerability 归一化后的漏洞字段。
	Vulnerability snapshotVulnerability `json:"vulnerability"`
	// Affected 归一化后的受影响产品。
	Affected []snapshotAffected `json:"affected"`
}

// snapshotVulnerability 是快照中的漏洞字段部分。
type snapshotVulnerability struct {
	PrimaryID      string     `json:"primary_id"`
	VulnType       string     `json:"vuln_type"`
	CWEIDs         []string   `json:"cwe_ids"`
	Title          string     `json:"title"`
	Description    string     `json:"description"`
	Severity       string     `json:"severity"`
	CVSSv3Score    *float64   `json:"cvss_v3_score"`
	CVSSv3Vector   string     `json:"cvss_v3_vector"`
	CVSSv4Score    *float64   `json:"cvss_v4_score"`
	CVSSv4Vector   string     `json:"cvss_v4_vector"`
	PublishedAt    *time.Time `json:"published_at"`
	ModifiedAt     *time.Time `json:"modified_at"`
	IsDomesticOnly bool       `json:"is_domestic_only"`
	Status         string     `json:"status"`
	RefURLs        []string   `json:"ref_urls"`
	SourcePriority int        `json:"source_priority"`
}

// snapshotAffected 是快照中的受影响产品部分。
type snapshotAffected struct {
	Source                string `json:"source"`
	Vendor                string `json:"vendor"`
	Product               string `json:"product"`
	ProductDisplay        string `json:"product_display"`
	Ecosystem             string `json:"ecosystem"`
	CPE                   string `json:"cpe"`
	RangeKind             string `json:"range_kind"`
	VersionStart          string `json:"version_start"`
	VersionStartExclusive bool   `json:"version_start_exclusive"`
	VersionEnd            string `json:"version_end"`
	VersionEndInclusive   bool   `json:"version_end_inclusive"`
	VersionExact          string `json:"version_exact"`
	LastAffected          string `json:"last_affected"`
	VersionRangeRaw       string `json:"version_range_raw"`
}

// newSnapshot 由来源记录构造归一化快照。
//
// 关键不变量：
//   - status / severity 经 domain.NormalizeStatus / domain.NormalizeSeverity 归一，
//     否则真实数据里的 "REJECTED"、"HIGH" 会撞上数据库 CHECK 约束；
//   - source / vendor / product 经 domain.NormalizeSource / NormalizeVendor /
//     NormalizeProduct 归一，与唯一键口径一致；
//   - 受影响产品统一走 domain.EnsureVersionRangeRaw，保证 version_range_raw 非空。
func newSnapshot(rec domain.SourceRecord) sourceSnapshot {
	v := rec.Vulnerability
	snap := sourceSnapshot{
		Version:  snapshotVersion,
		Source:   domain.NormalizeSource(rec.Source),
		SourceID: strings.TrimSpace(rec.SourceID),
		Status:   normalizeStatusValue(rec.EffectiveStatus()),
		Vulnerability: snapshotVulnerability{
			// 快照里的规范 ID 与库中落库值同口径（domain.NormalizePrimaryID），
			// 后续从快照重建记录时不会因大小写差异产生第二个候选。
			PrimaryID:      domain.NormalizePrimaryID(v.PrimaryID),
			VulnType:       strings.TrimSpace(v.VulnType),
			CWEIDs:         trimNonEmpty(v.CWEIDs),
			Title:          strings.TrimSpace(v.Title),
			Description:    strings.TrimSpace(v.Description),
			Severity:       domain.NormalizeSeverity(string(v.Severity)),
			CVSSv3Score:    cloneFloatPtr(v.CVSSv3Score),
			CVSSv3Vector:   strings.TrimSpace(v.CVSSv3Vector),
			CVSSv4Score:    cloneFloatPtr(v.CVSSv4Score),
			CVSSv4Vector:   strings.TrimSpace(v.CVSSv4Vector),
			PublishedAt:    cloneTimePtr(v.PublishedAt),
			ModifiedAt:     cloneTimePtr(v.ModifiedAt),
			IsDomesticOnly: v.IsDomesticOnly,
			Status:         normalizeStatusValue(v.Status),
			RefURLs:        trimNonEmpty(v.RefURLs),
			SourcePriority: rec.SourcePriority,
		},
		Affected: make([]snapshotAffected, 0, len(rec.Affected)),
	}
	for _, p := range rec.Affected {
		p = domain.EnsureVersionRangeRaw(p)
		snap.Affected = append(snap.Affected, snapshotAffected{
			Source:                p.Source,
			Vendor:                p.Vendor,
			Product:               p.Product,
			ProductDisplay:        strings.TrimSpace(p.ProductDisplay),
			Ecosystem:             strings.TrimSpace(p.Ecosystem),
			CPE:                   strings.TrimSpace(p.CPE),
			RangeKind:             normalizeRangeKind(p.RangeKind),
			VersionStart:          strings.TrimSpace(p.VersionStart),
			VersionStartExclusive: p.VersionStartExclusive,
			VersionEnd:            strings.TrimSpace(p.VersionEnd),
			VersionEndInclusive:   p.VersionEndInclusive,
			VersionExact:          strings.TrimSpace(p.VersionExact),
			LastAffected:          strings.TrimSpace(p.LastAffected),
			VersionRangeRaw:       p.VersionRangeRaw,
		})
	}
	return snap
}

// toRecord 把快照还原为来源记录，供后续合并使用。
func (s sourceSnapshot) toRecord() domain.SourceRecord {
	rec := domain.SourceRecord{
		Source:         s.Source,
		SourceID:       s.SourceID,
		Status:         domain.Status(s.Status),
		SourcePriority: s.Vulnerability.SourcePriority,
		Vulnerability: domain.Vulnerability{
			PrimaryID:      s.Vulnerability.PrimaryID,
			VulnType:       s.Vulnerability.VulnType,
			CWEIDs:         append([]string(nil), s.Vulnerability.CWEIDs...),
			Title:          s.Vulnerability.Title,
			Description:    s.Vulnerability.Description,
			Severity:       domain.Severity(s.Vulnerability.Severity),
			CVSSv3Score:    cloneFloatPtr(s.Vulnerability.CVSSv3Score),
			CVSSv3Vector:   s.Vulnerability.CVSSv3Vector,
			CVSSv4Score:    cloneFloatPtr(s.Vulnerability.CVSSv4Score),
			CVSSv4Vector:   s.Vulnerability.CVSSv4Vector,
			PublishedAt:    cloneTimePtr(s.Vulnerability.PublishedAt),
			ModifiedAt:     cloneTimePtr(s.Vulnerability.ModifiedAt),
			IsDomesticOnly: s.Vulnerability.IsDomesticOnly,
			Status:         domain.Status(s.Vulnerability.Status),
			RefURLs:        append([]string(nil), s.Vulnerability.RefURLs...),
		},
	}
	for _, a := range s.Affected {
		rec.Affected = append(rec.Affected, domain.AffectedProduct{
			Source:                a.Source,
			Vendor:                a.Vendor,
			Product:               a.Product,
			ProductDisplay:        a.ProductDisplay,
			Ecosystem:             a.Ecosystem,
			CPE:                   a.CPE,
			RangeKind:             a.RangeKind,
			VersionStart:          a.VersionStart,
			VersionStartExclusive: a.VersionStartExclusive,
			VersionEnd:            a.VersionEnd,
			VersionEndInclusive:   a.VersionEndInclusive,
			VersionExact:          a.VersionExact,
			LastAffected:          a.LastAffected,
			VersionRangeRaw:       a.VersionRangeRaw,
		})
	}
	return rec
}

// normalizeStatusValue 归一化状态：空串保持空串（表示未声明），
// 其余取值经 domain.NormalizeStatus 归一为 active/withdrawn/rejected。
func normalizeStatusValue(s domain.Status) string {
	if strings.TrimSpace(string(s)) == "" {
		return ""
	}
	return domain.NormalizeStatus(string(s))
}

// normalizeRangeKind 归一化版本区间语义，取值与数据库 CHECK 约束一致。
func normalizeRangeKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "semver":
		return "semver"
	case "cpe":
		return "cpe"
	default:
		return "unknown"
	}
}

// trimNonEmpty 去除空白项并返回新切片。
func trimNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if v := strings.TrimSpace(s); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// cloneFloatPtr 复制浮点指针。
func cloneFloatPtr(v *float64) *float64 {
	if v == nil {
		return nil
	}
	f := *v
	return &f
}

// cloneTimePtr 复制时间指针。
func cloneTimePtr(v *time.Time) *time.Time {
	if v == nil {
		return nil
	}
	t := *v
	return &t
}

// ---------------------------------------------------------------------------
// 身份候选
// ---------------------------------------------------------------------------

// idInTextPattern 匹配文本中的公开漏洞标识（CVE / CNNVD / CNVD / GHSA / OSV / AVD
// 以及 GO- / PYSEC- / RUSTSEC- / DSA- / USN- 等生态级 advisory 编号）。
//
// 前缀表来自 domain 层的全局家族注册表（domain.GlobalIDFamilyPrefixes）：
// 参考链接里能解析出哪些公开编号，必须与"哪些编号被当成全局唯一编号"是同一份口径，
// 否则会出现"家族表认得 GO-、链接解析却不认 GO-"的裂缝
// （Minor-3-1 与 Minor-3-2 叠加时尤其致命：链接里解析不出编号，跨源链接无从谈起）。
//
// 编号体允许出现 ':'（如 "RHSA-2021:0001"），但每个分隔段都必须以字母数字开头，
// 因此不会把 "osv:GO-2021-0001" 里的命名空间分隔符吃进编号体
// （匹配从 "GO-" 开始，':' 在匹配起点之前）。
var idInTextPattern = regexp.MustCompile(`(?i)(` +
	strings.Join(domain.GlobalIDFamilyPrefixes(), "|") +
	`)[A-Za-z0-9]+(?:[._:-][A-Za-z0-9]+)*`)

// identityCandidates 拆分来源记录的身份候选：
//
//   - primary：记录自身声明的规范 ID（vulnerability.primary_id），
//     是全局身份，可匹配任意来源的漏洞行；
//   - sourceID：源内 ID（vulnerability_sources.source_id），
//     只允许匹配**同一 source** 的行——短 source_id（如 "12345"）
//     参与全局 primary_id 匹配会造成无关漏洞被错误合并；
//   - referenced：从参考链接中解析出的其它公开 ID，只能匹配
//     非 CVE 主键的行——CVE 之间的关联必须由记录自身声明，
//     否则一条漏洞的"相关链接"会把两个不相关的 CVE 错误合并。
//     referenced 是唯一的跨来源合并通道。
//     候选同时包含**裸 id** 与**命名空间形态**（"<来源>:<裸 id>"）：
//     库内的规范 ID 可能是命名空间形态（源内局部编号的规范形态、
//     或历史数据），只拿裸 id 去比永远不相等，显式跨源链接会失效
//     （Minor-3-2）。
//
// 归一口径：三个候选一律经 domain.NormalizePrimaryID 归一，
// 与写入路径（upsertRecordTx）共用同一个函数。
// 查、写两侧口径一致是幂等入库的前提：只写不查时，小写候选命中不了
// 库里已存在的大写主键，会走 INSERT 并在写入时被归一成大写，
// 直接撞上 vulnerabilities_primary_id_key 唯一约束，整条记录回滚丢失。
//
// 大小写口径（M-5）：只有 CVE- / CNNVD- / CNVD- 前缀统一大写；
// GHSA- / OSV- / AVD- 等是大小写敏感的不透明标识，保持来源原样，
// 因此"同一个 GHSA 的两种大小写落库两行"属于预期行为。
//
// 源内局部编号的命名空间形态（Important-F2）：
// 源内局部编号回落成库内规范 ID 时会加源命名空间（"<source>:<source_id>"），
// 因此 sourceID 通道里也带上这个形态 —— 否则加命名空间之后，
// "只匹配同源"的通道再也命中不了本来源自己那一行（库里存的是命名空间形态），
// 同源匹配就得全靠明细行兜底。带上之后同源匹配依旧由本通道承担，
// 且命名空间里含来源名，跨源不可能互相命中。
//
// 命名空间候选只在"源内局部编号"时追加（不是无条件追加）：
// 全局唯一家族编号的库内规范形态是**裸编号**（canonicalPrimaryID 的回落规则），
// "<source>:<全局编号>" 这种形态库里不存在，加了也是永不命中的死候选；
// 源内局部编号的库内规范形态才是命名空间形态，必须显式带上才能命中。
// 这条分支由 TestIdentityCandidates_NamespacedForms 固化（Minor-3-5）。
func identityCandidates(rec domain.SourceRecord) (primary, sourceID, referenced []string) {
	primary = appendNonEmpty(primary, domain.NormalizePrimaryID(rec.Vulnerability.PrimaryID))
	sourceID = appendNonEmpty(sourceID, domain.NormalizePrimaryID(rec.SourceID))
	if s := domain.NormalizePrimaryID(rec.SourceID); s != "" && domain.GlobalIDFamily(s) == "" {
		sourceID = appendNonEmpty(sourceID, localNamespacedID(rec.Source, s))
	}
	for _, u := range rec.Vulnerability.RefURLs {
		for _, m := range idInTextPattern.FindAllString(u, -1) {
			id := domain.NormalizePrimaryID(m)
			if id == "" {
				continue
			}
			referenced = appendNonEmpty(referenced, id)
			// 命名空间形态候选（Minor-3-2）：
			// 库内可能存在 "<来源>:<编号>" 形态的规范 ID（源内局部编号的规范形态，
			// 以及历史数据），裸 id 与之不相等 → 显式跨源链接失效
			// （同一条 advisory 在库里落成两行）。
			// 这里同时试"当前来源"与全部受控来源的命名空间形态。
			for _, ns := range referenceNamespaces(rec.Source) {
				referenced = appendNonEmpty(referenced, ns+":"+id)
			}
		}
	}
	return primary, sourceID, referenced
}

// referenceNamespaces 返回参考链接候选要尝试的命名空间（不含冒号）。
//
// 取值：当前来源 + 全部受控来源（domain.ControlledSources），去重后按出现顺序返回。
//
// 为什么试"全部受控来源"而不只是当前来源：
// 参考链接里解析出的裸 id 只说明"有个叫这个的编号"，不说明它是**哪个来源**的编号。
// 库内源内局部编号的规范形态是 "<来源>:<编号>"，只有带上正确的来源名才相等。
// 若只试当前来源，指向**另一来源**局部编号的显式链接永远命不中
// （Minor-3-2 的复审用例）。受控来源集合是入库层承认的来源标识，
// 覆盖了库里可能出现的命名空间形态；非受控来源（如 govuln）写出的
// "<来源>:<编号>" 无法从裸 id 反推，这类行只能靠主键/源内通道命中。
func referenceNamespaces(source string) []string {
	out := make([]string, 0, len(domain.ControlledSources())+1)
	seen := map[string]bool{}
	add := func(s string) {
		s = domain.NormalizeSource(s)
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(source)
	for _, s := range domain.ControlledSources() {
		add(s)
	}
	return out
}

// localNamespacedID 把源内局部编号包装成带源命名空间的规范 ID。
//
// 形式："<归一化来源>:<归一化源内编号>"，例如 "osv:12345"。
//
// 为什么这样设计：
//   - **跨源不撞唯一键**：vulnerabilities.primary_id 是全局唯一键，
//     源内局部编号（"12345"）在不同来源之间会重复，直接回落会让两个
//     互不相干的漏洞被并成同一行（标题、严重性、引用被混合，
//     后续向量化与检索会输出错误内容）。加上来源命名空间后，
//     两个来源的同号记录落到不同的规范 ID 上，数据一条不丢。
//   - **确定性**：形态只由"归一化来源名 + 归一化源内编号"决定，
//     不含时间戳、随机数、批次序号等易变成分；
//     同一条记录重复同步必然得到同一个规范 ID，
//     这是幂等入库的前提（规范 ID 是唯一键的载体，不能每次同步都变）。
//   - **可读**：来源名与编号用 ':' 分隔，肉眼即可看出这条记录来自哪个源，
//     便于排查"这个编号为什么带了前缀"。
//
// 来源名为空时返回空串：拼不出命名空间的局部编号没有可用主键，
// 由调用方按"无可用主键"跳过（计入失败），绝不允许拼出 ":12345" 这种残缺形态。
func localNamespacedID(source, sourceID string) string {
	ns := domain.NormalizeSource(source)
	if ns == "" {
		return ""
	}
	s := domain.NormalizePrimaryID(sourceID)
	if s == "" {
		return ""
	}
	return ns + ":" + s
}

// canonicalPrimaryID 返回记录应写入的规范 ID（vulnerabilities.primary_id）。
//
// 一句话口径：**入库层身份键一律取 `vulnerabilities.primary_id`**，
// 不得从 MergeVulnerability 的输出取身份
// （MergeVulnerability 的 PrimaryID 只回答"这些记录在讲哪个漏洞"，
// 见 internal/etl/merge.go 的【口径提示（Minor-1）】与
// internal/etl/store_internal_test.go 的
// TestMergeVulnerability_PrimaryIDIsNotDBCanonicalID）。
//
// 口径（控制器裁定）：
//   - 优先取记录自身的 primary_id（经 domain.NormalizePrimaryID 归一）；
//   - primary_id 为空时回落 source_id，但**必须按 ID 家族区分**：
//     全局唯一家族（CVE/CNNVD/CNVD/GHSA/OSV/AVD/GO/PYSEC/…）的编号
//     直接回落为 source_id；
//     源内局部编号（纯数字、短编号等）回落为 "<source>:<source_id>"，
//     即加源命名空间（见 localNamespacedID）。
//   - 两者都为空 → 返回空串，表示没有可用主键，调用方按既有路径跳过。
//
// 为什么必须区分家族（Important-F2）：
// source_id 并不总是全局唯一的公开编号。
//   - 家族编号（CVE-2024-9001 这类）在任何来源下都指同一个漏洞，
//     回落成它、与其他来源的同名行合并是**正确**的跨源合并；
//   - 源内局部编号（"12345" 这类）只在来源内部有意义，
//     跨源同名多半是两条不相干的漏洞。修复前直接回落，
//     两个来源的同号记录会被并进同一行 —— 静默的跨源误合并，
//     比"可见失败"更危险（数据看似入库成功，内容却是错的）。
//
// 关键约束：**不得**把 source_id 与 primary_id 一起喂给 domain.ChoosePrimaryID。
// source_id 是源内 ID（可能是短编号，也可能是跨来源的 CVE 形态），
// 一起参与挑选会让 source_id 抢走规范 ID 的位置：
// 写入侧与查询侧 primary 通道（只用 primary_id）的口径必须完全相同，
// 否则"查得到的行"不是"写入的行"，INSERT 会撞唯一约束把记录整条丢弃。
func canonicalPrimaryID(rec domain.SourceRecord) string {
	if id := domain.NormalizePrimaryID(rec.Vulnerability.PrimaryID); id != "" {
		return id
	}
	s := domain.NormalizePrimaryID(rec.SourceID)
	if s == "" {
		// 既没有自报 primary_id，也没有源内 ID：没有可用主键。
		return ""
	}
	if domain.GlobalIDFamily(s) != "" {
		// 全局唯一家族：直接回落，与其它来源的同名行合并是正确行为。
		return s
	}
	// 源内局部编号：加源命名空间，避免跨源同号被静默合并成一条漏洞。
	return localNamespacedID(rec.Source, s)
}

// lookupKeys 返回候选的查询键集合：去掉重复与空值。
//
// 归一化由 domain.NormalizePrimaryID 统一负责（只大写 CVE-/CNNVD-/CNVD- 前缀），
// 查询侧与写入侧共用同一口径，保证"查到的行"就是"写入的行"。
func lookupKeys(candidates []string) []string {
	out := make([]string, 0, len(candidates))
	seen := make(map[string]bool, len(candidates))
	for _, c := range candidates {
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// orEmpty 把 nil 切片换成空切片，避免向 pgx 传 nil 数组。
func orEmpty(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

// appendNonEmpty 追加非空候选并去重。
func appendNonEmpty(list []string, v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return list
	}
	for _, existing := range list {
		if existing == v {
			return list
		}
	}
	return append(list, v)
}

// ---------------------------------------------------------------------------
// 入库
// ---------------------------------------------------------------------------

// upsertRecord 把一条来源记录幂等地写入数据库。
//
// 整个过程在单个事务内完成，包含：
//   - 身份匹配：命中已有漏洞行则复用（必要时重键或合并两行）；
//   - 字段合并：合并同一漏洞的全部来源快照后写入 vulnerabilities；
//   - 明细与派生数据：vulnerability_sources / affected_products /
//     product_aliases / embedding_jobs。
//
// 身份口径（与写入路径的规范 ID 口径一致）：
//   - 规范 ID 只取记录自身的 primary_id；primary_id 为空时回落 source_id；
//   - primary_id 与 source_id 都为空 → 没有任何可用主键候选，返回错误；
//   - source_id 为空 → 无法定位来源明细行，返回错误。
//
// 无可用主键的记录由调用方计入失败，绝不插入空串
// （vulnerabilities.primary_id 是 NOT NULL UNIQUE）。
func upsertRecord(ctx context.Context, pool *pgxpool.Pool, rec domain.SourceRecord) error {
	if strings.TrimSpace(rec.Vulnerability.PrimaryID) == "" && strings.TrimSpace(rec.SourceID) == "" {
		return ErrEmptyPrimaryID
	}
	if strings.TrimSpace(rec.SourceID) == "" {
		return ErrEmptySourceID
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("开启入库事务失败：%w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := upsertRecordTx(ctx, tx, rec); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("提交入库事务失败：%w", err)
	}
	return nil
}

// upsertRecordTx 在既有事务内完成单条记录的幂等入库。
func upsertRecordTx(ctx context.Context, tx pgx.Tx, rec domain.SourceRecord) error {
	source := domain.NormalizeSource(rec.Source)
	sourceID := strings.TrimSpace(rec.SourceID)

	snap := newSnapshot(rec)
	snapJSON, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("序列化归一化快照失败：%w", err)
	}
	raw := rec.Raw
	if len(raw) == 0 || !json.Valid(raw) {
		raw = json.RawMessage("{}")
	}

	primary, sourceIDCand, referenced := identityCandidates(rec)

	// 1) 找出与本记录身份相关的漏洞行（候选已按 domain.NormalizePrimaryID 归一）。
	matched, err := findCandidateVulns(ctx, tx, source, primary, sourceIDCand, referenced)
	if err != nil {
		return err
	}
	// 2) 同源同 ID 的明细行（本次将被覆盖）也参与身份判定。
	detail, err := findDetailVulnerability(ctx, tx, source, sourceID)
	if err != nil {
		return err
	}
	matched = appendMatched(matched, detail)

	// 3) 选保留行，其余命中行并入（spec §6.4 记录生命周期：两行合并）。
	var keeper vulnRow
	created := false
	if len(matched) == 0 {
		// 规范 ID 只取记录自身的 primary_id（为空才回落 source_id），
		// 与查询侧 primary 通道口径完全相同：
		// 查询侧 primary 通道查的就是 NormalizePrimaryID(primary_id)，
		// 写入侧再把 source_id 一起喂给 ChoosePrimaryID，
		// 会让 source_id 抢走规范 ID 的位置 —— 两侧口径一旦不同，
		// "查得到的行"就不是"写入的行"，INSERT 会撞
		// vulnerabilities_primary_id_key 唯一约束，整条事务回滚、记录被丢弃。
		//
		// 回落 source_id 时按 ID 家族区分（见 canonicalPrimaryID）：
		// 全局唯一家族的编号直接回落（跨源同名行本就是同一个漏洞），
		// 源内局部编号回落为带源命名空间的形态（跨源同号不撞唯一键、
		// 不静默合并成一条不相干的漏洞）。
		newPrimary := canonicalPrimaryID(rec)
		if newPrimary == "" {
			return ErrEmptyPrimaryID
		}
		// INSERT 前按规范 ID 复查：只要该规范 ID 已有行，就必须并入那一行，
		// 不能 INSERT。这是防止任何口径差异再次撞唯一约束的最后一道闸。
		// 复查只用 primary_id 精确匹配（不带 id<> 排除）：
		// id 列是 uuid 类型，与空串比较会报
		// "invalid input syntax for type uuid"，导致整批入库失败。
		//
		// 复查命中的归属语义：
		//   - newPrimary 来自记录自报的 primary_id → 命中行只能是同一个漏洞，
		//     并入正确；
		//   - newPrimary 是全局唯一家族的 source_id → 命中行是其它来源的同名行，
		//     而家族编号全局唯一，并入正是想要的跨源合并；
		//   - newPrimary 是带源命名空间的形态 → 命名空间里含来源名，
		//     按构造只可能命中本来源自己那一行，并入正确。
		//
		// TOCTOU 取舍（Minor-2，控制器裁定为可接受）：
		// 复查与 INSERT 之间存在理论上的检查-使用竞态。这里**故意不改**成
		// `ON CONFLICT DO NOTHING`：
		//   - 同一进程内入库是串行的（逐记录、逐事务提交），
		//     复查到 INSERT 之间不会有其它写入者插入同一规范 ID；
		//   - 跨进程并发时，竞态只会表现为可见的 UNIQUE 约束失败，
		//     该条记录计入 failed 并回滚，绝不会静默污染数据；
		//     而 `ON CONFLICT DO NOTHING` 会把竞态变成"静默跳过"——
		//     记录被吞掉、漏洞行建出来却是空的，明细不落库，
		//     表面成功、实际丢数据，比可见失败更危险。
		// 因此保留"可见失败优于静默丢数据"这一取舍。
		existing, found, err := findVulnByPrimaryExact(ctx, tx, newPrimary)
		if err != nil {
			return err
		}
		if found {
			// 规范 ID 已被占用：并入既有行，走与命中候选完全相同的合并/改挂路径。
			keeper = existing
		} else {
			keeper, err = insertVulnerability(ctx, tx, newPrimary)
			if err != nil {
				return err
			}
			created = true
		}
	} else {
		keeper, matched = chooseKeeper(matched)
		if len(matched) > 0 {
			if err := mergeVulnerabilityRows(ctx, tx, keeper.ID, matched); err != nil {
				return err
			}
		}
	}

	// 4) 合并字段 + 必要的重键。
	merged, records, err := mergeWithKeeper(ctx, tx, keeper, rec, source, sourceID)
	if err != nil {
		return err
	}
	keeper, merged, records, err = reconcilePrimaryID(ctx, tx, keeper, rec, source, sourceID, merged, records)
	if err != nil {
		return err
	}

	// 5) 写入主表（终态保护 + 变更检测）。
	changed, err := writeVulnerability(ctx, tx, keeper, merged)
	if err != nil {
		return err
	}

	// 6) 写入来源明细（含归一化快照）。
	if err := upsertSourceRow(ctx, tx, keeper.ID, source, sourceID, raw, snapJSON); err != nil {
		return err
	}

	// 7) 受影响产品：只处理同一漏洞的记录，去重口径与唯一键一致。
	affected := mergeAffectedOf(records, rec)
	if err := upsertAffectedProducts(ctx, tx, keeper.ID, affected); err != nil {
		return err
	}

	// 8) 别名派生（spec §6.7 / C3）。
	if err := upsertDerivedAliases(ctx, tx, affected); err != nil {
		return err
	}

	// 9) 向量任务：内容变化才入队。
	if changed || created {
		if err := enqueueEmbedding(ctx, tx, keeper.ID); err != nil {
			return err
		}
	}
	return nil
}

// vulnRow 是漏洞行的 (id, primary_id) 视图。
type vulnRow struct {
	ID        string
	PrimaryID string
}

// appendMatched 追加一个命中的漏洞行（按 id 去重）。
func appendMatched(rows []vulnRow, r vulnRow) []vulnRow {
	if r.ID == "" {
		return rows
	}
	for _, existing := range rows {
		if existing.ID == r.ID {
			return rows
		}
	}
	return append(rows, r)
}

// findCandidateVulns 查询与身份候选相关的漏洞行。
//
// 匹配规则：
//   - primary 候选可匹配任意来源的行（规范 ID 是全局身份）；
//   - sourceID 候选只匹配同一 source 的行（M-2）：
//     "同一来源"通过该行的 vulnerability_sources.source 判定
//     （vulnerabilities 表本身没有 source 列）；
//   - referenced 候选只匹配非 CVE 主键的行，避免"参考链接里提到的 CVE"
//     造成错误合并；跨来源合并只允许走这一条通道。
//
// 同源判定用 lower(s.source) = $3 而不是 s.source = $3：
// 写入侧的 source 已经由 domain.NormalizeSource 归一为小写，
// 这里再兜一层 lower()，防止历史数据里 source 的大小写不一致
// （例如遗留的 "NVD"）导致同源判定失效、记录被拆成多行。
//
// 三组候选的取值都已由 domain.NormalizePrimaryID 归一，与写入路径同口径。
func findCandidateVulns(ctx context.Context, tx pgx.Tx, source string,
	primary, sourceID, referenced []string) ([]vulnRow, error) {
	primary = lookupKeys(primary)
	sourceID = lookupKeys(sourceID)
	referenced = lookupKeys(referenced)
	if len(primary) == 0 && len(sourceID) == 0 && len(referenced) == 0 {
		return nil, nil
	}
	const q = `
		SELECT v.id::text, v.primary_id
		FROM vulnerabilities v
		WHERE v.primary_id = ANY($1::text[])
		   OR (v.primary_id = ANY($2::text[])
		       AND EXISTS (SELECT 1 FROM vulnerability_sources s
		                   WHERE s.vulnerability_id = v.id AND lower(s.source) = $3))
		   OR (v.primary_id = ANY($4::text[]) AND v.primary_id NOT LIKE 'CVE-%')
		ORDER BY v.primary_id`
	rows, err := tx.Query(ctx, q, orEmpty(primary), orEmpty(sourceID), source, orEmpty(referenced))
	if err != nil {
		return nil, fmt.Errorf("查询候选漏洞行失败：%w", err)
	}
	defer rows.Close()
	var out []vulnRow
	for rows.Next() {
		var r vulnRow
		if err := rows.Scan(&r.ID, &r.PrimaryID); err != nil {
			return nil, fmt.Errorf("读取候选漏洞行失败：%w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历候选漏洞行失败：%w", err)
	}
	return out, nil
}

// findDetailVulnerability 查询同源同 ID 的明细行所属的漏洞行。
//
// 口径（控制器裁定）：source_id 保持来源原样、**大小写敏感** ——
// 同一来源的同一个编号出现两种大小写时，会落成两条明细行（属预期行为）；
// 漏洞行仍是同一行。明细行的唯一键 (source, source_id) 也是大小写敏感的，
// 因此这里按 (source, source_id) 精确匹配即可。
func findDetailVulnerability(ctx context.Context, tx pgx.Tx, source, sourceID string) (vulnRow, error) {
	const q = `
		SELECT v.id::text, v.primary_id
		FROM vulnerability_sources s
		JOIN vulnerabilities v ON v.id = s.vulnerability_id
		WHERE s.source=$1 AND s.source_id=$2`
	var r vulnRow
	err := tx.QueryRow(ctx, q, source, sourceID).Scan(&r.ID, &r.PrimaryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return vulnRow{}, nil
	}
	if err != nil {
		return vulnRow{}, fmt.Errorf("查询来源明细行失败：%w", err)
	}
	return r, nil
}

// chooseKeeper 按规范 ID 回退链挑选保留行，其余行需要并入保留行。
func chooseKeeper(rows []vulnRow) (vulnRow, []vulnRow) {
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		if strings.TrimSpace(r.PrimaryID) != "" {
			ids = append(ids, r.PrimaryID)
		}
	}
	best := domain.ChoosePrimaryID(ids)
	if best != "" {
		for i, r := range rows {
			if r.PrimaryID == best {
				others := make([]vulnRow, 0, len(rows)-1)
				others = append(others, rows[:i]...)
				others = append(others, rows[i+1:]...)
				return r, others
			}
		}
	}
	others := make([]vulnRow, 0, len(rows)-1)
	others = append(others, rows[1:]...)
	return rows[0], others
}

// mergeVulnerabilityRows 把 dropIDs 的行并入 keepID。
//
// 级联改挂（spec §6.4）：
//   - vulnerability_sources：明细行改挂到保留漏洞；
//   - affected_products：受影响产品改挂到保留漏洞；
//   - embedding_jobs：向量任务改挂到保留漏洞；
//   - 最后删除被合并的漏洞行。
//
// 改挂前先清理与保留行冲突的行，保证唯一键
// （vulnerability_sources 的 (source, source_id)、
// affected_products 的 (vulnerability_id, source, vendor, product, version_range_raw)、
// embedding_jobs 的 (vulnerability_id)）不冲突。
func mergeVulnerabilityRows(ctx context.Context, tx pgx.Tx, keepID string, drop []vulnRow) error {
	for _, d := range drop {
		if d.ID == keepID {
			continue
		}
		// 来源明细：同 (source, source_id) 只保留一条。
		if _, err := tx.Exec(ctx, `
			DELETE FROM vulnerability_sources a USING vulnerability_sources b
			WHERE a.vulnerability_id = $1 AND b.vulnerability_id = $2
			  AND a.source = b.source AND a.source_id = b.source_id`,
			keepID, d.ID); err != nil {
			return fmt.Errorf("合并来源明细失败：%w", err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE vulnerability_sources SET vulnerability_id=$1 WHERE vulnerability_id=$2`,
			keepID, d.ID); err != nil {
			return fmt.Errorf("改挂来源明细失败：%w", err)
		}
		// 受影响产品：同口径去重后改挂。
		if _, err := tx.Exec(ctx, `
			DELETE FROM affected_products a USING affected_products b
			WHERE a.vulnerability_id = $1 AND b.vulnerability_id = $2
			  AND a.source = b.source
			  AND a.vendor IS NOT DISTINCT FROM b.vendor
			  AND a.product = b.product
			  AND a.version_range_raw = b.version_range_raw`,
			keepID, d.ID); err != nil {
			return fmt.Errorf("合并受影响产品失败：%w", err)
		}
		if _, err := tx.Exec(ctx,
			`UPDATE affected_products SET vulnerability_id=$1 WHERE vulnerability_id=$2`,
			keepID, d.ID); err != nil {
			return fmt.Errorf("改挂受影响产品失败：%w", err)
		}
		// 向量任务：改挂并置为待办。
		if _, err := tx.Exec(ctx, `
			INSERT INTO embedding_jobs (vulnerability_id, status, attempts, updated_at)
			SELECT $1, 'pending', attempts, NOW() FROM embedding_jobs WHERE vulnerability_id=$2
			ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`,
			keepID, d.ID); err != nil {
			return fmt.Errorf("合并向量任务失败：%w", err)
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM embedding_jobs WHERE vulnerability_id=$1`, d.ID); err != nil {
			return fmt.Errorf("清理向量任务失败：%w", err)
		}
		if _, err := tx.Exec(ctx,
			`DELETE FROM vulnerabilities WHERE id=$1`, d.ID); err != nil {
			return fmt.Errorf("删除被合并漏洞行失败：%w", err)
		}
	}
	return nil
}

// insertVulnerability 新建漏洞行（仅写入规范 ID，其余字段稍后统一更新）。
func insertVulnerability(ctx context.Context, tx pgx.Tx, primaryID string) (vulnRow, error) {
	const q = `INSERT INTO vulnerabilities (primary_id) VALUES ($1) RETURNING id::text`
	var id string
	if err := tx.QueryRow(ctx, q, primaryID).Scan(&id); err != nil {
		return vulnRow{}, fmt.Errorf("新建漏洞行失败：%w", err)
	}
	return vulnRow{ID: id, PrimaryID: primaryID}, nil
}

// mergeWithKeeper 读取保留漏洞的全部来源快照（排除本次将被覆盖的同源明细），
// 与本条记录一起合并出最终字段。
func mergeWithKeeper(ctx context.Context, tx pgx.Tx, keeper vulnRow, rec domain.SourceRecord,
	source, sourceID string) (domain.Vulnerability, []domain.SourceRecord, error) {
	records, err := loadSourceRecords(ctx, tx, keeper.ID, source, sourceID)
	if err != nil {
		return domain.Vulnerability{}, nil, err
	}
	records = append(records, rec)
	return MergeVulnerability(records), records, nil
}

// reconcilePrimaryID 按 C1 回退链校正规范 ID（重键）。
//
// 若合并结果给出的规范 ID 与保留行不同：
//   - 该 ID 已被另一行占用 → 把保留行并入那一行，重新合并；
//   - 该 ID 尚未被占用 → 直接改键（spec §6.4 重键）。
//
// 规范 ID 的候选口径：只取各来源记录**自报的 primary_id**（外加保留行当前主键），
// 详见 canonicalPrimaryOfRecords。
func reconcilePrimaryID(ctx context.Context, tx pgx.Tx, keeper vulnRow, rec domain.SourceRecord,
	source, sourceID string, merged domain.Vulnerability, records []domain.SourceRecord) (
	vulnRow, domain.Vulnerability, []domain.SourceRecord, error) {
	for i := 0; i < 8; i++ {
		target := canonicalPrimaryOfRecords(records, keeper.PrimaryID)
		if target == "" || target == keeper.PrimaryID {
			return keeper, merged, records, nil
		}
		other, found, err := findVulnByPrimary(ctx, tx, target, keeper.ID)
		if err != nil {
			return keeper, merged, records, err
		}
		if found {
			// 规范 ID 已被另一行占用：并入那一行后重新合并。
			if err := mergeVulnerabilityRows(ctx, tx, other.ID, []vulnRow{keeper}); err != nil {
				return keeper, merged, records, err
			}
			keeper = other
		} else {
			if _, err := tx.Exec(ctx,
				`UPDATE vulnerabilities SET primary_id=$1, updated_at=NOW() WHERE id=$2`,
				target, keeper.ID); err != nil {
				return keeper, merged, records, fmt.Errorf("重键失败：%w", err)
			}
			keeper.PrimaryID = target
			return keeper, merged, records, nil
		}
		merged, records, err = mergeWithKeeper(ctx, tx, keeper, rec, source, sourceID)
		if err != nil {
			return keeper, merged, records, err
		}
	}
	return keeper, merged, records, nil
}

// canonicalPrimaryOfRecords 按 C1 回退链从合并记录的 primary_id 中选出规范 ID。
//
// 关键口径：候选**只取各来源记录自报的 primary_id**（外加保留行当前的主键），
// **不取 source_id**。
//
// 原因：source_id 是源内 ID，可能是短编号，也可能是跨来源的 CVE 形态。
// 若把它一起喂给 domain.ChoosePrimaryID，它会抢走规范 ID 的位置，
// 于是"记录自报的 OSV 编号"被"CVE 形态的 source_id"顶替，
// 两个本来无关的漏洞被并成一行 —— 而跨来源合并只允许走 RefURLs 的
// referenced 通道（同一漏洞的跨源关联必须由记录自身声明）。
//
// 取舍（控制器裁定）：宁可分开，也不得丢数据、不得让短 ID 跨源误合并。
// 因此 source_id 形态与 primary_id 形态矛盾、且目标行已存在时，
// 两条记录落成两条独立漏洞行（各自带一条明细行）。
//
// 保留行当前的主键排在候选最前，保证既有行的规范 ID 稳定；
// 只有当合并结果里出现了回退链更优先的候选（CVE > CNNVD > CNVD > 其它）时才重键。
func canonicalPrimaryOfRecords(records []domain.SourceRecord, keeperPrimary string) string {
	candidates := make([]string, 0, len(records)+1)
	if id := strings.TrimSpace(keeperPrimary); id != "" {
		candidates = append(candidates, domain.NormalizePrimaryID(id))
	}
	for _, r := range records {
		if id := strings.TrimSpace(r.Vulnerability.PrimaryID); id != "" {
			candidates = append(candidates, domain.NormalizePrimaryID(id))
		}
	}
	return domain.ChoosePrimaryID(candidates)
}

// findVulnByPrimary 按规范 ID 查找漏洞行（排除 excludeID）。
func findVulnByPrimary(ctx context.Context, tx pgx.Tx, primaryID, excludeID string) (vulnRow, bool, error) {
	const q = `SELECT id::text, primary_id FROM vulnerabilities WHERE primary_id=$1 AND id<>$2`
	var r vulnRow
	err := tx.QueryRow(ctx, q, primaryID, excludeID).Scan(&r.ID, &r.PrimaryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return vulnRow{}, false, nil
	}
	if err != nil {
		return vulnRow{}, false, fmt.Errorf("查询规范 ID 冲突行失败：%w", err)
	}
	return r, true, nil
}

// findVulnByPrimaryExact 按规范 ID 精确查找漏洞行（不排除任何行）。
//
// 与 findVulnByPrimary 的区别：后者带 id<> 排除条件，而 id 列是 uuid 类型，
// 与空串比较会报 "invalid input syntax for type uuid"（实测导致整批入库失败）。
// 因此"INSERT 前按规范 ID 复查"必须用本函数：只按 primary_id 精确匹配。
func findVulnByPrimaryExact(ctx context.Context, tx pgx.Tx, primaryID string) (vulnRow, bool, error) {
	const q = `SELECT id::text, primary_id FROM vulnerabilities WHERE primary_id=$1`
	var r vulnRow
	err := tx.QueryRow(ctx, q, primaryID).Scan(&r.ID, &r.PrimaryID)
	if errors.Is(err, pgx.ErrNoRows) {
		return vulnRow{}, false, nil
	}
	if err != nil {
		return vulnRow{}, false, fmt.Errorf("查询规范 ID 行失败：%w", err)
	}
	return r, true, nil
}

// loadSourceRecords 读取某漏洞已入库的来源快照，并还原为来源记录。
//
// excludeSource/excludeSourceID 指定的明细行会被排除：该明细行正被本次记录
// 覆盖，若把旧快照一起参与合并，旧值会盖住新值。
func loadSourceRecords(ctx context.Context, tx pgx.Tx, vulnID, excludeSource, excludeSourceID string) (
	[]domain.SourceRecord, error) {
	const q = `
		SELECT normalized
		FROM vulnerability_sources
		WHERE vulnerability_id=$1 AND NOT (source=$2 AND source_id=$3)
		ORDER BY id`
	rows, err := tx.Query(ctx, q, vulnID, excludeSource, excludeSourceID)
	if err != nil {
		return nil, fmt.Errorf("读取来源快照失败：%w", err)
	}
	defer rows.Close()
	var out []domain.SourceRecord
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return nil, fmt.Errorf("读取来源快照失败：%w", err)
		}
		var snap sourceSnapshot
		if err := json.Unmarshal(payload, &snap); err != nil {
			return nil, fmt.Errorf("解析归一化快照失败：%w", err)
		}
		out = append(out, snap.toRecord())
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历来源快照失败：%w", err)
	}
	return out, nil
}

// mergeAffectedOf 合并受影响产品：只处理同一漏洞的记录，
// 去重口径与数据库唯一键一致。
func mergeAffectedOf(records []domain.SourceRecord, rec domain.SourceRecord) []domain.AffectedProduct {
	var existing []domain.AffectedProduct
	for _, r := range records {
		if r.Source == rec.Source && r.SourceID == rec.SourceID {
			continue
		}
		existing = append(existing, r.Affected...)
	}
	return MergeAffected(existing, rec.Affected)
}

// upsertSourceRow 写入来源明细行（含归一化快照）。
//
// 口径（控制器裁定）：source_id 保持来源原样、**大小写敏感**，
// 不做大小写归一也不折叠 —— 同一来源的同一个编号出现两种大小写时，
// 落成两条明细行（漏洞行仍是同一行），属预期行为。
// 唯一键 (source, source_id) 与该口径一致（大小写敏感）。
func upsertSourceRow(ctx context.Context, tx pgx.Tx, vulnID, source, sourceID string,
	raw json.RawMessage, snapJSON []byte) error {
	const q = `
		INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw, normalized, fetched_at)
		VALUES ($1, $2, $3, $4, $5, NOW())
		ON CONFLICT (source, source_id) DO UPDATE SET
			vulnerability_id = EXCLUDED.vulnerability_id,
			raw = EXCLUDED.raw,
			normalized = EXCLUDED.normalized,
			fetched_at = NOW()`
	if _, err := tx.Exec(ctx, q, vulnID, source, sourceID, []byte(raw), snapJSON); err != nil {
		return fmt.Errorf("写入来源明细失败：%w", err)
	}
	return nil
}

// upsertAffectedProducts 幂等写入受影响产品。
//
// vendor 写 ” 而不是 NULL：唯一键
// UNIQUE (vulnerability_id, source, vendor, product, version_range_raw) 中
// Postgres 的 NULL 互异，空 vendor 写 NULL 会让唯一约束失效、导致丢行。
func upsertAffectedProducts(ctx context.Context, tx pgx.Tx, vulnID string,
	affected []domain.AffectedProduct) error {
	const q = `
		INSERT INTO affected_products (
			vulnerability_id, source, vendor, product, product_display, ecosystem, cpe, range_kind,
			version_start, version_start_exclusive, version_end, version_end_inclusive, version_exact,
			last_affected, version_range_raw)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT (vulnerability_id, source, vendor, product, version_range_raw) DO UPDATE SET
			product_display = COALESCE(EXCLUDED.product_display, affected_products.product_display),
			ecosystem = COALESCE(EXCLUDED.ecosystem, affected_products.ecosystem),
			cpe = COALESCE(EXCLUDED.cpe, affected_products.cpe),
			range_kind = EXCLUDED.range_kind,
			version_start = COALESCE(EXCLUDED.version_start, affected_products.version_start),
			version_start_exclusive = EXCLUDED.version_start_exclusive,
			version_end = COALESCE(EXCLUDED.version_end, affected_products.version_end),
			version_end_inclusive = EXCLUDED.version_end_inclusive,
			version_exact = COALESCE(EXCLUDED.version_exact, affected_products.version_exact),
			last_affected = COALESCE(EXCLUDED.last_affected, affected_products.last_affected)`
	for _, p := range affected {
		p = domain.EnsureVersionRangeRaw(p)
		// vendor 写 '' 而不是 NULL：Postgres 中 NULL 互异，
		// 写 NULL 会让唯一键失效、导致丢行。
		vendor := p.Vendor
		if _, err := tx.Exec(ctx, q,
			vulnID,
			p.Source,
			vendor,
			p.Product,
			nullIfEmpty(p.ProductDisplay),
			nullIfEmpty(p.Ecosystem),
			nullIfEmpty(p.CPE),
			normalizeRangeKind(p.RangeKind),
			nullIfEmpty(p.VersionStart),
			p.VersionStartExclusive,
			nullIfEmpty(p.VersionEnd),
			p.VersionEndInclusive,
			nullIfEmpty(p.VersionExact),
			nullIfEmpty(p.LastAffected),
			p.VersionRangeRaw,
		); err != nil {
			return fmt.Errorf("写入受影响产品失败：%w", err)
		}
	}
	return nil
}

// upsertDerivedAliases 从已入库数据派生产品别名（spec §6.7 / C3）。
//
// 派生来源：
//   - 带 CPE 的记录：来源标记为 derived_cpe；
//   - 国内源（cnnvd/cnvd）记录：来源标记为 derived_domestic。
//
// 别名归一化统一调用 domain.NormalizeAlias，唯一键口径与数据库一致。
func upsertDerivedAliases(ctx context.Context, tx pgx.Tx, affected []domain.AffectedProduct) error {
	const q = `
		INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (alias_norm, vendor, product) DO UPDATE SET
			alias_display = COALESCE(NULLIF(EXCLUDED.alias_display, ''), product_aliases.alias_display)`
	for _, p := range affected {
		product := domain.NormalizeProduct(p.Product)
		if product == "" {
			continue
		}
		display := strings.TrimSpace(p.ProductDisplay)
		if display == "" {
			continue
		}
		aliasNorm := domain.NormalizeAlias(display)
		if aliasNorm == "" || aliasNorm == domain.NormalizeAlias(product) {
			continue
		}
		source := ""
		switch {
		case strings.TrimSpace(p.CPE) != "":
			source = "derived_cpe"
		case domain.IsDomesticSource(p.Source):
			source = "derived_domestic"
		default:
			continue
		}
		if _, err := tx.Exec(ctx, q,
			aliasNorm,
			domain.NormalizeVendor(p.Vendor),
			product,
			display,
			source,
		); err != nil {
			return fmt.Errorf("写入派生别名失败：%w", err)
		}
	}
	return nil
}

// enqueueEmbedding 把漏洞加入向量任务队列（内容变化时）。
func enqueueEmbedding(ctx context.Context, tx pgx.Tx, vulnID string) error {
	const q = `
		INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		VALUES ($1, 'pending', NOW())
		ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`
	if _, err := tx.Exec(ctx, q, vulnID); err != nil {
		return fmt.Errorf("写入向量任务失败：%w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// 主表写入
// ---------------------------------------------------------------------------

// vulnState 是 vulnerabilities 表一行（相关列）的值视图，用于变更检测。
type vulnState struct {
	PrimaryID      string
	VulnType       sql.NullString
	Title          sql.NullString
	Description    sql.NullString
	Severity       sql.NullString
	CVSSv3Score    sql.NullFloat64
	CVSSv3Vector   sql.NullString
	CVSSv4Score    sql.NullFloat64
	CVSSv4Vector   sql.NullString
	PublishedAt    sql.NullTime
	ModifiedAt     sql.NullTime
	IsDomesticOnly bool
	Status         sql.NullString
	CWEIDs         []string
	RefURLs        []string
}

// loadVulnState 读取漏洞行的当前状态。
func loadVulnState(ctx context.Context, tx pgx.Tx, vulnID string) (vulnState, error) {
	const q = `
		SELECT primary_id, vuln_type, title, description, severity,
		       cvss_v3_score, cvss_v3_vector, cvss_v4_score, cvss_v4_vector,
		       published_at, modified_at, is_domestic_only, status,
		       COALESCE(cwe_ids, ARRAY[]::text[]), COALESCE(ref_urls, ARRAY[]::text[])
		FROM vulnerabilities WHERE id=$1`
	var s vulnState
	err := tx.QueryRow(ctx, q, vulnID).Scan(
		&s.PrimaryID, &s.VulnType, &s.Title, &s.Description, &s.Severity,
		&s.CVSSv3Score, &s.CVSSv3Vector, &s.CVSSv4Score, &s.CVSSv4Vector,
		&s.PublishedAt, &s.ModifiedAt, &s.IsDomesticOnly, &s.Status,
		&s.CWEIDs, &s.RefURLs,
	)
	if err != nil {
		return vulnState{}, fmt.Errorf("读取漏洞行失败：%w", err)
	}
	return s, nil
}

// stateFromMerged 由合并结果构造状态视图。
func stateFromMerged(v domain.Vulnerability) vulnState {
	status := domain.NormalizeStatus(string(v.Status))
	if strings.TrimSpace(string(v.Status)) == "" {
		status = string(domain.StatusActive)
	}
	return vulnState{
		PrimaryID:      strings.TrimSpace(v.PrimaryID),
		VulnType:       nullString(v.VulnType),
		Title:          nullString(v.Title),
		Description:    nullString(v.Description),
		Severity:       sql.NullString{String: domain.NormalizeSeverity(string(v.Severity)), Valid: true},
		CVSSv3Score:    nullFloat(v.CVSSv3Score),
		CVSSv3Vector:   nullString(v.CVSSv3Vector),
		CVSSv4Score:    nullFloat(v.CVSSv4Score),
		CVSSv4Vector:   nullString(v.CVSSv4Vector),
		PublishedAt:    nullTime(v.PublishedAt),
		ModifiedAt:     nullTime(v.ModifiedAt),
		IsDomesticOnly: v.IsDomesticOnly,
		Status:         sql.NullString{String: status, Valid: true},
		CWEIDs:         trimNonEmpty(v.CWEIDs),
		RefURLs:        trimNonEmpty(v.RefURLs),
	}
}

// writeVulnerability 把合并结果写入 vulnerabilities，返回内容是否发生变化。
//
// 终态保护：库中已是 withdrawn/rejected 的漏洞不会被新来的 active 改回。
//
// updated_at 语义（M-1）：只在漏洞内容**实际变化**时才刷新。
// 每次同步都无条件刷新 updated_at 会让"最后变更时间"退化成"最后同步时间"，
// 失去语义。变更检测比较归一后的关键字段
// （title / description / severity / status / CVSS 四列 / cwe_ids / ref_urls /
// modified_at，另含 vuln_type / published_at / is_domestic_only / primary_id）。
func writeVulnerability(ctx context.Context, tx pgx.Tx, keeper vulnRow, merged domain.Vulnerability) (bool, error) {
	current, err := loadVulnState(ctx, tx, keeper.ID)
	if err != nil {
		return false, err
	}
	next := stateFromMerged(merged)
	// primary_id 由重键逻辑单独维护，这里以库中实际值为准，避免误判变更。
	next.PrimaryID = keeper.PrimaryID
	// 终态优先：库中终态不被新记录的 active 覆盖。
	if current.Status.Valid {
		cur := domain.Status(current.Status.String)
		if cur.Terminality() > domain.Status(next.Status.String).Terminality() {
			next.Status = sql.NullString{String: string(cur), Valid: true}
		}
	}
	changed := !vulnStateEqual(current, next)

	const q = `
		UPDATE vulnerabilities SET
			vuln_type=$2, title=$3, description=$4, severity=$5,
			cvss_v3_score=$6, cvss_v3_vector=$7, cvss_v4_score=$8, cvss_v4_vector=$9,
			published_at=$10, modified_at=$11, is_domestic_only=$12, status=$13,
			cwe_ids=$14, ref_urls=$15,
			updated_at = CASE WHEN $16 THEN NOW() ELSE vulnerabilities.updated_at END
		WHERE id=$1`
	if _, err := tx.Exec(ctx, q,
		keeper.ID,
		nullIfEmpty(next.VulnType.String),
		nullIfEmpty(next.Title.String),
		nullIfEmpty(next.Description.String),
		next.Severity.String,
		nullIfEmptyFloat(next.CVSSv3Score),
		nullIfEmpty(next.CVSSv3Vector.String),
		nullIfEmptyFloat(next.CVSSv4Score),
		nullIfEmpty(next.CVSSv4Vector.String),
		nullIfEmptyTime(next.PublishedAt),
		nullIfEmptyTime(next.ModifiedAt),
		next.IsDomesticOnly,
		next.Status.String,
		nullIfEmptySlice(next.CWEIDs),
		nullIfEmptySlice(next.RefURLs),
		changed,
	); err != nil {
		return false, fmt.Errorf("更新漏洞行失败：%w", err)
	}
	return changed, nil
}

// vulnStateEqual 比较两行状态是否一致。
//
// 时间列用 Equal 比较而不是结构体相等：time.Time 的 == 比较的是内部
// 表示（秒/纳秒/时区指针），同一个时刻在不同时区表示下不相等，
// 会把"内容没变"误判成"内容变了"，进而错误地刷新 updated_at。
func vulnStateEqual(a, b vulnState) bool {
	return a.PrimaryID == b.PrimaryID &&
		a.VulnType == b.VulnType &&
		a.Title == b.Title &&
		a.Description == b.Description &&
		a.Severity == b.Severity &&
		a.CVSSv3Score == b.CVSSv3Score &&
		a.CVSSv3Vector == b.CVSSv3Vector &&
		a.CVSSv4Score == b.CVSSv4Score &&
		a.CVSSv4Vector == b.CVSSv4Vector &&
		equalNullTime(a.PublishedAt, b.PublishedAt) &&
		equalNullTime(a.ModifiedAt, b.ModifiedAt) &&
		a.IsDomesticOnly == b.IsDomesticOnly &&
		a.Status == b.Status &&
		equalStrings(a.CWEIDs, b.CWEIDs) &&
		equalStrings(a.RefURLs, b.RefURLs)
}

// equalNullTime 比较两个可空时间：都为空视为相等，否则按时刻比较。
func equalNullTime(a, b sql.NullTime) bool {
	if a.Valid != b.Valid {
		return false
	}
	if !a.Valid {
		return true
	}
	return a.Time.Equal(b.Time)
}

// equalStrings 比较两个字符串切片（顺序敏感）。
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// nullString 把空串转为 NULL 值。
func nullString(s string) sql.NullString {
	v := strings.TrimSpace(s)
	return sql.NullString{String: v, Valid: v != ""}
}

// nullFloat 把 nil 指针转为 NULL 值。
func nullFloat(v *float64) sql.NullFloat64 {
	if v == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *v, Valid: true}
}

// nullTime 把 nil 指针转为 NULL 值。
func nullTime(v *time.Time) sql.NullTime {
	if v == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: *v, Valid: true}
}

// nullIfEmpty 把空串转为 NULL。
func nullIfEmpty(s string) any {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	return strings.TrimSpace(s)
}

// nullIfEmptyFloat 把空值转为 NULL。
func nullIfEmptyFloat(v sql.NullFloat64) any {
	if !v.Valid {
		return nil
	}
	return v.Float64
}

// nullIfEmptyTime 把空值转为 NULL。
func nullIfEmptyTime(v sql.NullTime) any {
	if !v.Valid {
		return nil
	}
	return v.Time
}

// nullIfEmptySlice 把空切片转为 NULL。
func nullIfEmptySlice(v []string) any {
	if len(v) == 0 {
		return nil
	}
	return v
}
