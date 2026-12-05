package osv

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/diting/diting/internal/cvss"
	"github.com/diting/diting/internal/domain"
)

// advisory 是 OSV JSON 的最小解析结构。
//
// 实测字段（控制器 2026-12-04）：id / aliases / summary / details /
// published / modified / withdrawn / references[] / affected[] /
// database_specific / severity[]。
type advisory struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases"`
	Upstream   []string `json:"upstream"`
	Summary    string   `json:"summary"`
	Details    string   `json:"details"`
	Published  string   `json:"published"`
	Modified   string   `json:"modified"`
	Withdrawn  string   `json:"withdrawn"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
			PURL      string `json:"purl"`
		} `json:"package"`
		Ranges []struct {
			Type   string `json:"type"`
			Events []struct {
				Introduced   string `json:"introduced"`
				Fixed        string `json:"fixed"`
				LastAffected string `json:"last_affected"`
				Limit        string `json:"limit"`
			} `json:"events"`
		} `json:"ranges"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string   `json:"severity"`
		CWEIDs   []string `json:"cwe_ids"`
	} `json:"database_specific"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

// parseAdvisory 把一条 OSV JSON 解析成归一化后的来源记录。
func parseAdvisory(ecosystem string, raw []byte) (domain.SourceRecord, error) {
	var a advisory
	if err := json.Unmarshal(raw, &a); err != nil {
		return domain.SourceRecord{}, fmt.Errorf("解析 OSV JSON 失败：%w", err)
	}
	if strings.TrimSpace(a.ID) == "" {
		return domain.SourceRecord{}, fmt.Errorf("OSV 记录缺少 id")
	}

	rec := domain.SourceRecord{
		Source:   domain.NormalizeSource(SourceName),
		SourceID: strings.TrimSpace(a.ID),
		Raw:      append(json.RawMessage(nil), raw...),
	}

	// 规范 ID：优先首个 CVE 别名；其次 upstream 里的 CVE；
	// 都没有时回落用自身 id（GHSA-/OSV-/生态编号本身就是全局唯一公开编号）。
	//
	// upstream 是发行版 advisory 指向上游漏洞的通道：Alpine 的
	// ALPINE-CVE-2006-20001 自身 id 不是 CVE，但 upstream 里有
	// CVE-2006-20001 —— 不用它的话这条记录会以 Alpine 编号为主键，
	// 和 cvelistV5 的同一条漏洞对不上。
	primary := ""
	for _, alias := range a.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			primary = domain.NormalizePrimaryID(alias)
			break
		}
	}
	if primary == "" {
		for _, up := range a.Upstream {
			up = strings.TrimSpace(up)
			if up == "" {
				continue
			}
			if strings.HasPrefix(strings.ToUpper(up), "CVE-") {
				primary = domain.NormalizePrimaryID(up)
				break
			}
		}
	}
	if primary == "" {
		primary = domain.NormalizePrimaryID(a.ID)
	}
	rec.Vulnerability.PrimaryID = primary

	// 状态：withdrawn 非空 → withdrawn；否则 active。
	status := domain.Status(domain.NormalizeStatus("active"))
	if strings.TrimSpace(a.Withdrawn) != "" {
		status = domain.Status(domain.NormalizeStatus("withdrawn"))
	}
	rec.Status = status
	rec.Vulnerability.Status = status

	rec.Vulnerability.Title = strings.TrimSpace(a.Summary)
	rec.Vulnerability.Description = strings.TrimSpace(a.Details)
	rec.Vulnerability.PublishedAt = parseTime(a.Published)
	rec.Vulnerability.ModifiedAt = parseTime(a.Modified)

	// 严重等级与 CVSS：优先 database_specific.severity（大写）；
	// severity[] 只有向量串，用 internal/cvss 补出分数（v4 不算分数）。
	sev := domain.Severity(domain.NormalizeSeverity(a.DatabaseSpecific.Severity))
	for _, s := range a.Severity {
		vector := strings.TrimSpace(s.Score)
		if vector == "" {
			continue
		}
		kind, _, err := cvss.ParseKind(vector)
		if err != nil {
			continue
		}
		if kind == cvss.KindV4 {
			// v4 没有闭式公式：只保留向量串，不给分数。
			if rec.Vulnerability.CVSSv4Vector == "" {
				rec.Vulnerability.CVSSv4Vector = vector
			}
			continue
		}
		score, vectorSev, err := cvss.ParseV3Vector(vector)
		if err != nil {
			continue
		}
		if rec.Vulnerability.CVSSv3Vector == "" {
			rec.Vulnerability.CVSSv3Score = &score
			rec.Vulnerability.CVSSv3Vector = vector
			if sev == domain.SeverityUnknown {
				sev = domain.Severity(vectorSev)
			}
		}
	}
	rec.Vulnerability.Severity = sev

	// CWE：只取 database_specific.cwe_ids。
	for _, id := range a.DatabaseSpecific.CWEIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		rec.Vulnerability.CWEIDs = append(rec.Vulnerability.CWEIDs, strings.ToUpper(id))
	}
	if len(rec.Vulnerability.CWEIDs) > 0 {
		rec.Vulnerability.VulnType = rec.Vulnerability.CWEIDs[0]
	}

	// 参考链接：来源自带链接 + 其余别名转成的 NVD 链接
	// （供 ETL 的 referenced 通道做跨源合并）。
	for _, r := range a.References {
		if u := strings.TrimSpace(r.URL); u != "" {
			rec.Vulnerability.RefURLs = append(rec.Vulnerability.RefURLs, u)
		}
	}
	for _, alias := range a.Aliases {
		alias = strings.TrimSpace(alias)
		if alias == "" || strings.HasPrefix(strings.ToUpper(alias), "CVE-") {
			continue
		}
		rec.Vulnerability.RefURLs = append(rec.Vulnerability.RefURLs,
			"https://nvd.nist.gov/vuln/detail/"+alias)
	}

	// 受影响产品。
	for _, aff := range a.Affected {
		rec.Affected = append(rec.Affected, affectedProducts(ecosystem, aff)...)
	}
	return rec, nil
}

// affectedProducts 把一条 affected 映射成受影响产品列表。
//
// ranges 优先（构造 semver 区间）；ranges 缺失时才用 versions 逐条生成
// 精确版本记录。GIT 区间不做版本过滤（range_kind=unknown）。
func affectedProducts(ecosystem string, aff struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
		PURL      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []struct {
			Introduced   string `json:"introduced"`
			Fixed        string `json:"fixed"`
			LastAffected string `json:"last_affected"`
			Limit        string `json:"limit"`
		} `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}) []domain.AffectedProduct {
	product := domain.NormalizeProduct(aff.Package.Name)
	// ecosystem 取这条 affected 自己的 package.ecosystem（一条 advisory
	// 可能同时影响多个生态），并归一成基础生态名；缺失时用外层生态。
	eco := BaseEcosystem(aff.Package.Ecosystem)
	if eco == "" {
		eco = BaseEcosystem(ecosystem)
	}

	var out []domain.AffectedProduct
	usedRange := false
	for _, r := range aff.Ranges {
		usedRange = true
		kind := domain.NormalizeRangeKind("unknown")
		switch strings.ToUpper(strings.TrimSpace(r.Type)) {
		case "ECOSYSTEM", "SEMVER":
			kind = domain.NormalizeRangeKind("semver")
		default:
			// GIT 及其它类型不做版本过滤。
			kind = domain.NormalizeRangeKind("unknown")
		}
		for _, ev := range r.Events {
			p := domain.AffectedProduct{
				Source:         domain.NormalizeSource(SourceName),
				Vendor:         "", // OSV 不提供厂商，留空串（唯一键含 vendor，不得写 NULL）
				Product:        product,
				ProductDisplay: aff.Package.Name,
				Ecosystem:      eco,
				RangeKind:      kind,
			}
			if v := strings.TrimSpace(ev.Introduced); v != "" {
				p.VersionStart = v
			}
			if v := strings.TrimSpace(ev.Fixed); v != "" {
				p.VersionEnd = v
			}
			if v := strings.TrimSpace(ev.LastAffected); v != "" {
				p.LastAffected = v
			}
			if kind == domain.NormalizeRangeKind("semver") {
				p.VersionRangeRaw = rangeRaw(ev.Introduced, ev.Fixed, ev.LastAffected)
			} else {
				p.VersionRangeRaw = "git:" + strings.TrimSpace(r.Type)
			}
			out = append(out, domain.EnsureVersionRangeRaw(p))
		}
	}

	if !usedRange {
		// 没有区间：逐个精确版本。
		for _, v := range aff.Versions {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			p := domain.AffectedProduct{
				Source:          domain.NormalizeSource(SourceName),
				Vendor:          "",
				Product:         product,
				ProductDisplay:  aff.Package.Name,
				Ecosystem:       eco,
				RangeKind:       domain.NormalizeRangeKind("unknown"),
				VersionExact:    v,
				VersionRangeRaw: "=" + v,
			}
			out = append(out, domain.EnsureVersionRangeRaw(p))
		}
	}
	return out
}

// rangeRaw 拼出版本区间的源原文键。
func rangeRaw(introduced, fixed, lastAffected string) string {
	var parts []string
	if v := strings.TrimSpace(introduced); v != "" {
		parts = append(parts, ">="+v)
	}
	if v := strings.TrimSpace(fixed); v != "" {
		parts = append(parts, "<"+v)
	}
	if v := strings.TrimSpace(lastAffected); v != "" {
		parts = append(parts, "<="+v)
	}
	if len(parts) == 0 {
		return "unknown"
	}
	return strings.Join(parts, " ")
}

// parseTime 解析 OSV 的时间串（RFC3339，容忍只有日期的形态）。
func parseTime(s string) *time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	layouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z", "2006-01-02"}
	for _, l := range layouts {
		if t, err := time.Parse(l, s); err == nil {
			return &t
		}
	}
	return nil
}
