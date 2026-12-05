package etl_test

import (
	"testing"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
)

func f64(v float64) *float64 { return &v }

func tm(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func TestMergeVulnerability_TitlePriority(t *testing.T) {
	// 高优先级来源（cvelistv5）标题为空时，取下一个非空标题，不被空值覆盖。
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{}},
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Title: "新标题"}},
	})
	if got.Title != "新标题" {
		t.Fatalf("标题 = %q, 期望 %q", got.Title, "新标题")
	}

	// 多个非空标题时按源优先级取第一个非空（cvelistv5 > nvd）。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Title: "NVD 标题"}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Title: "cvelist 标题"}},
	})
	if got.Title != "cvelist 标题" {
		t.Fatalf("标题 = %q, 期望 %q", got.Title, "cvelist 标题")
	}

	// 低优先级来源的空标题不覆盖高优先级来源已有的标题。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Title: "旧标题"}},
		{Source: "osv", SourceID: "OSV-2024-1", Vulnerability: domain.Vulnerability{Title: ""}},
	})
	if got.Title != "旧标题" {
		t.Fatalf("标题 = %q, 期望 %q", got.Title, "旧标题")
	}
}

func TestMergeVulnerability_DescriptionPriority(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Description: ""}},
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Description: "NVD 描述"}},
		{Source: "avd", SourceID: "AVD-2024-1", Vulnerability: domain.Vulnerability{Description: "AVD 描述"}},
	})
	if got.Description != "NVD 描述" {
		t.Fatalf("描述 = %q, 期望 %q", got.Description, "NVD 描述")
	}
}

func TestMergeVulnerability_CVSSPrefersNVD(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(9.8),
			CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		}},
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(7.5),
			CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		}},
	})
	if got.CVSSv3Score == nil || *got.CVSSv3Score != 7.5 {
		t.Fatalf("CVSSv3Score = %v, 期望 7.5 (NVD 优先)", got.CVSSv3Score)
	}
	if got.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
		t.Fatalf("CVSSv3Vector = %q, 期望 NVD 向量", got.CVSSv3Vector)
	}

	// NVD 缺失 CVSS 时回退到 cvelistV5。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(9.8),
			CVSSv3Vector: "cvelist 向量",
		}},
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{}},
	})
	if got.CVSSv3Score == nil || *got.CVSSv3Score != 9.8 {
		t.Fatalf("CVSSv3Score = %v, 期望 9.8 (cvelistV5 兜底)", got.CVSSv3Score)
	}
	if got.CVSSv3Vector != "cvelist 向量" {
		t.Fatalf("CVSSv3Vector = %q, 期望 %q", got.CVSSv3Vector, "cvelist 向量")
	}

	// NVD 与 cvelistV5 都没有时回退到其它来源。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "osv", SourceID: "OSV-2024-1", Vulnerability: domain.Vulnerability{
			CVSSv4Score:  f64(5.3),
			CVSSv4Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		}},
	})
	if got.CVSSv4Score == nil || *got.CVSSv4Score != 5.3 {
		t.Fatalf("CVSSv4Score = %v, 期望 5.3", got.CVSSv4Score)
	}
}

func TestMergeVulnerability_PublishedMinModifiedMax(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			PublishedAt: tm("2024-05-01T00:00:00Z"),
			ModifiedAt:  tm("2024-06-01T00:00:00Z"),
		}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			PublishedAt: tm("2024-04-01T00:00:00Z"),
			ModifiedAt:  tm("2024-07-01T00:00:00Z"),
		}},
	})
	if got.PublishedAt == nil || !got.PublishedAt.Equal(*tm("2024-04-01T00:00:00Z")) {
		t.Fatalf("PublishedAt = %v, 期望最早 2024-04-01", got.PublishedAt)
	}
	if got.ModifiedAt == nil || !got.ModifiedAt.Equal(*tm("2024-07-01T00:00:00Z")) {
		t.Fatalf("ModifiedAt = %v, 期望最晚 2024-07-01", got.ModifiedAt)
	}
}

func TestMergeVulnerability_KeepsStrongerSeverity(t *testing.T) {
	cases := []struct {
		name string
		a, b domain.Severity
		want domain.Severity
	}{
		{"critical 胜出", domain.SeverityCritical, domain.SeverityHigh, domain.SeverityCritical},
		{"high 胜出", domain.SeverityHigh, domain.SeverityMedium, domain.SeverityHigh},
		{"medium 胜出", domain.SeverityMedium, domain.SeverityLow, domain.SeverityMedium},
		{"low 胜出", domain.SeverityLow, domain.SeverityUnknown, domain.SeverityLow},
		{"unknown 兜底", domain.SeverityUnknown, "", domain.SeverityUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := etl.MergeVulnerability([]domain.SourceRecord{
				{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Severity: tc.a}},
				{Source: "avd", SourceID: "AVD-2024-1", Vulnerability: domain.Vulnerability{Severity: tc.b}},
			})
			if got.Severity != tc.want {
				t.Fatalf("Severity = %q, 期望 %q", got.Severity, tc.want)
			}
		})
	}
}

func TestMergeVulnerability_StatusTerminalPriority(t *testing.T) {
	// active 不会覆盖 withdrawn。
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusWithdrawn},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Status: domain.StatusActive},
	})
	if got.Status != domain.StatusWithdrawn {
		t.Fatalf("Status = %q, 期望 withdrawn", got.Status)
	}

	// rejected 比 withdrawn 更终态。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusWithdrawn},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Status: domain.StatusRejected},
	})
	if got.Status != domain.StatusRejected {
		t.Fatalf("Status = %q, 期望 rejected", got.Status)
	}

	// 记录级 Status 缺省时回退到 Vulnerability.Status。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Status: domain.StatusRejected}},
	})
	if got.Status != domain.StatusRejected {
		t.Fatalf("Status = %q, 期望 rejected", got.Status)
	}

	// 全部 active 时保持 active。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusActive},
	})
	if got.Status != domain.StatusActive {
		t.Fatalf("Status = %q, 期望 active", got.Status)
	}
}

func TestMergeVulnerability_IsDomesticOnly(t *testing.T) {
	cases := []struct {
		name    string
		records []domain.SourceRecord
		want    bool
	}{
		{
			name: "只有国内源且无 CVE 关联",
			records: []domain.SourceRecord{
				{Source: "cnnvd", SourceID: "CNNVD-2024-001"},
			},
			want: true,
		},
		{
			name: "国内源 + OSV（无 CVE）",
			records: []domain.SourceRecord{
				{Source: "cnnvd", SourceID: "CNNVD-2024-001"},
				{Source: "osv", SourceID: "OSV-2024-1"},
			},
			want: true,
		},
		{
			name: "国内源 + CVE 关联",
			records: []domain.SourceRecord{
				{Source: "cnnvd", SourceID: "CNNVD-2024-001"},
				{Source: "cvelistv5", SourceID: "CVE-2024-0001"},
			},
			want: false,
		},
		{
			name: "国内源 + 别名指向 CVE",
			records: []domain.SourceRecord{
				{Source: "cnnvd", SourceID: "CNNVD-2024-001"},
				{Source: "osv", SourceID: "OSV-2024-1", Vulnerability: domain.Vulnerability{PrimaryID: "CVE-2024-0001"}},
			},
			want: false,
		},
		{
			name: "只有 OSV",
			records: []domain.SourceRecord{
				{Source: "osv", SourceID: "OSV-2024-1"},
			},
			want: false,
		},
		{
			name: "只有 AVD",
			records: []domain.SourceRecord{
				{Source: "avd", SourceID: "AVD-2024-1"},
			},
			want: false,
		},
		{
			name: "CNVD 也算国内源",
			records: []domain.SourceRecord{
				{Source: "cnvd", SourceID: "CNVD-2024-002"},
			},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := etl.MergeVulnerability(tc.records)
			if got.IsDomesticOnly != tc.want {
				t.Fatalf("IsDomesticOnly = %v, 期望 %v", got.IsDomesticOnly, tc.want)
			}
		})
	}
}

func TestMergeVulnerability_PrimaryID(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "avd", SourceID: "AVD-2024-1"},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001"},
	})
	if got.PrimaryID != "CVE-2024-0001" {
		t.Fatalf("PrimaryID = %q, 期望 CVE-2024-0001", got.PrimaryID)
	}

	// 只有国内源编号时取 CNNVD。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cnvd", SourceID: "CNVD-2024-002"},
		{Source: "cnnvd", SourceID: "CNNVD-2024-001"},
	})
	if got.PrimaryID != "CNNVD-2024-001" {
		t.Fatalf("PrimaryID = %q, 期望 CNNVD-2024-001", got.PrimaryID)
	}

	// 只有源自身 ID 时按源优先级取第一个非空。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "osv", SourceID: "OSV-2024-1"},
		{Source: "avd", SourceID: "AVD-2024-1"},
	})
	if got.PrimaryID != "OSV-2024-1" {
		t.Fatalf("PrimaryID = %q, 期望 OSV-2024-1", got.PrimaryID)
	}
}

func TestMergeVulnerability_UnionCWEAndRefURLs(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CWEIDs:  []string{"CWE-79"},
			RefURLs: []string{"https://example.com/a"},
		}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CWEIDs:  []string{"CWE-89", "CWE-79"},
			RefURLs: []string{"https://example.com/b", "https://example.com/a"},
		}},
	})
	// 并集按源优先级排序（cvelistv5 在 nvd 之前），重复项只保留一条。
	if len(got.CWEIDs) != 2 || got.CWEIDs[0] != "CWE-89" || got.CWEIDs[1] != "CWE-79" {
		t.Fatalf("CWEIDs = %v, 期望 [CWE-89 CWE-79]", got.CWEIDs)
	}
	if len(got.RefURLs) != 2 || got.RefURLs[0] != "https://example.com/b" || got.RefURLs[1] != "https://example.com/a" {
		t.Fatalf("RefURLs = %v, 期望去重后的两条", got.RefURLs)
	}
}

func TestMergeVulnerability_SourcePriorityOverride(t *testing.T) {
	// 显式 SourcePriority 生效：把 osv 提到最高优先级后标题应由 osv 提供。
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{Title: "cvelist 标题"}},
		{Source: "osv", SourceID: "OSV-2024-1", SourcePriority: 100, Vulnerability: domain.Vulnerability{Title: "osv 标题"}},
	})
	if got.Title != "osv 标题" {
		t.Fatalf("标题 = %q, 期望 %q", got.Title, "osv 标题")
	}
}

func TestMergeVulnerability_EmptySources(t *testing.T) {
	got := etl.MergeVulnerability(nil)
	if got.Status != domain.StatusActive {
		t.Fatalf("Status = %q, 期望 active", got.Status)
	}
	if got.Severity != domain.SeverityUnknown {
		t.Fatalf("Severity = %q, 期望 unknown", got.Severity)
	}
	if got.PrimaryID != "" || got.Title != "" {
		t.Fatalf("空输入应返回零值记录, 实际 %+v", got)
	}
}

func TestMergeAffected_DedupByRange(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: ">=1.0.0 <1.2.3", VersionStart: "1.0.0", VersionEnd: "1.2.3", RangeKind: "semver"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: ">=1.0.0 <1.2.3", ProductDisplay: "nginx"},
	}
	got := etl.MergeAffected(existing, incoming)
	if len(got) != 1 {
		t.Fatalf("去重后应只剩 1 条, 实际 %d 条", len(got))
	}
	// 保留信息更完整的一条：非空字段不被空值覆盖。
	if got[0].VersionStart != "1.0.0" || got[0].RangeKind != "semver" {
		t.Fatalf("合并后丢失信息: %+v", got[0])
	}
	if got[0].ProductDisplay != "nginx" {
		t.Fatalf("ProductDisplay = %q, 期望从 incoming 补齐", got[0].ProductDisplay)
	}
}

func TestMergeAffected_DifferentRangeKeepsBoth(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: ">=1.0.0 <1.2.3"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: ">=2.0.0 <2.1.0"},
	}
	got := etl.MergeAffected(existing, incoming)
	if len(got) != 2 {
		t.Fatalf("区间不同应保留 2 条, 实际 %d 条", len(got))
	}
}

func TestMergeAffected_FallbackKeyWhenRangeRawEmpty(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "osv", Vendor: "nodejs", Product: "node", VersionStart: "1.0.0", VersionEnd: "2.0.0", RangeKind: "semver", Ecosystem: "npm"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "osv", Vendor: "nodejs", Product: "node", VersionStart: "1.0.0", VersionEnd: "2.0.0", RangeKind: "semver", Ecosystem: "npm"},
	}
	got := etl.MergeAffected(existing, incoming)
	if len(got) != 1 {
		t.Fatalf("version_range_raw 为空时应按 7 段兜底键去重, 实际 %d 条", len(got))
	}
	if got[0].Ecosystem != "npm" {
		t.Fatalf("Ecosystem = %q, 期望 npm", got[0].Ecosystem)
	}

	// 兜底键不同（版本区间不同）时不合并。
	incoming = []domain.AffectedProduct{
		{Source: "osv", Vendor: "nodejs", Product: "node", VersionStart: "2.0.0", VersionEnd: "3.0.0", RangeKind: "semver", Ecosystem: "npm"},
	}
	got = etl.MergeAffected(existing, incoming)
	if len(got) != 2 {
		t.Fatalf("兜底键不同应保留 2 条, 实际 %d 条", len(got))
	}
}

// TestMergeAffected_DifferentEcosystemKeepsBoth ecosystem 进去重键（迁移 0005）。
//
// 同名产品在不同生态下是两条不同的产品行：OSV 的 GHSA-464c-974j-9xm6
// 同时含 npm 与 PyPI 的 aws-cdk-lib，版本区间还相同。
// 口径必须与数据库唯一键 (vulnerability_id, source, vendor, ecosystem,
// product, version_range_raw) 一致，否则内存合并与落库判定会打架。
func TestMergeAffected_DifferentEcosystemKeepsBoth(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "osv", Vendor: "", Product: "aws-cdk-lib", VersionRangeRaw: ">=0 <2.253.0", RangeKind: "semver", Ecosystem: "npm"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "osv", Vendor: "", Product: "aws-cdk-lib", VersionRangeRaw: ">=0 <2.253.0", RangeKind: "semver", Ecosystem: "pypi"},
	}
	got := etl.MergeAffected(existing, incoming)
	if len(got) != 2 {
		t.Fatalf("ecosystem 不同应保留 2 条, 实际 %d 条", len(got))
	}
	ecos := map[string]bool{}
	for _, p := range got {
		ecos[p.Ecosystem] = true
	}
	if !ecos["npm"] || !ecos["pypi"] {
		t.Fatalf("ecosystem 未分别保留: %+v", got)
	}
}

func TestMergeAffected_AppendsNewAndKeepsOrder(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "a"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "b"},
		{Source: "osv", Vendor: "nodejs", Product: "node", VersionRangeRaw: "c"},
	}
	got := etl.MergeAffected(existing, incoming)
	if len(got) != 3 {
		t.Fatalf("应保留 3 条, 实际 %d 条", len(got))
	}
	if got[0].VersionRangeRaw != "a" || got[1].VersionRangeRaw != "b" || got[2].VersionRangeRaw != "c" {
		t.Fatalf("顺序错误: %+v", got)
	}
}

func TestMergeAffected_DedupWithinIncoming(t *testing.T) {
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "a", ProductDisplay: "nginx"},
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "a"},
	}
	got := etl.MergeAffected(nil, incoming)
	if len(got) != 1 {
		t.Fatalf("incoming 内部也应去重, 实际 %d 条", len(got))
	}
	if got[0].ProductDisplay != "nginx" {
		t.Fatalf("ProductDisplay = %q, 期望保留", got[0].ProductDisplay)
	}
}

func TestMergeAffected_DoesNotMutateInput(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "a"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionRangeRaw: "a", ProductDisplay: "nginx"},
	}
	etl.MergeAffected(existing, incoming)
	if existing[0].ProductDisplay != "" {
		t.Fatalf("入参被修改: %+v", existing[0])
	}
}

// TestMergeVulnerability_NormalizesSeverityAndStatus 覆盖异形 severity / status：
// 大写、带空白、非法值都要得到确定的结果。
func TestMergeVulnerability_NormalizesSeverityAndStatus(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			Severity: "HIGH",
		}},
	})
	if got.Severity != domain.SeverityHigh {
		t.Fatalf("Severity = %q, 期望 high", got.Severity)
	}

	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			Severity: " critical ",
		}},
	})
	if got.Severity != domain.SeverityCritical {
		t.Fatalf("Severity = %q, 期望 critical", got.Severity)
	}

	// 非法 severity 回落 unknown。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			Severity: "bogus",
		}},
	})
	if got.Severity != domain.SeverityUnknown {
		t.Fatalf("Severity = %q, 期望 unknown", got.Severity)
	}

	// 大写 REJECTED 不能被当成 active。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Status: "REJECTED"},
	})
	if got.Status != domain.StatusRejected {
		t.Fatalf("Status = %q, 期望 rejected", got.Status)
	}

	// 带空白的 withdrawn 同样有效。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Status: "  withdrawn "},
	})
	if got.Status != domain.StatusWithdrawn {
		t.Fatalf("Status = %q, 期望 withdrawn", got.Status)
	}

	// 非法 status 回落 active。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Status: "bogus"},
	})
	if got.Status != domain.StatusActive {
		t.Fatalf("Status = %q, 期望 active", got.Status)
	}
}

// TestMergeVulnerability_StatusConflictTakesStrongerTerminality 覆盖双 status 字段冲突：
// 源级 Status 与漏洞级 Status 都参与判定，取终态更强者。
func TestMergeVulnerability_StatusConflictTakesStrongerTerminality(t *testing.T) {
	cases := []struct {
		name   string
		record domain.SourceRecord
		want   domain.Status
	}{
		{
			name:   "active + rejected → rejected",
			record: domain.SourceRecord{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusActive, Vulnerability: domain.Vulnerability{Status: domain.StatusRejected}},
			want:   domain.StatusRejected,
		},
		{
			name:   "withdrawn + active → withdrawn",
			record: domain.SourceRecord{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusWithdrawn, Vulnerability: domain.Vulnerability{Status: domain.StatusActive}},
			want:   domain.StatusWithdrawn,
		},
		{
			name:   "rejected + withdrawn → rejected",
			record: domain.SourceRecord{Source: "nvd", SourceID: "CVE-2024-0001", Status: domain.StatusRejected, Vulnerability: domain.Vulnerability{Status: domain.StatusWithdrawn}},
			want:   domain.StatusRejected,
		},
		{
			name:   "大写 active + 小写 rejected → rejected",
			record: domain.SourceRecord{Source: "nvd", SourceID: "CVE-2024-0001", Status: "ACTIVE", Vulnerability: domain.Vulnerability{Status: "rejected"}},
			want:   domain.StatusRejected,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := etl.MergeVulnerability([]domain.SourceRecord{tc.record})
			if got.Status != tc.want {
				t.Fatalf("Status = %q, 期望 %q", got.Status, tc.want)
			}
		})
	}
}

// TestMergeVulnerability_CVSSSameSource 断言最终 CVSS 分数与向量来自同一条来源记录。
func TestMergeVulnerability_CVSSSameSource(t *testing.T) {
	// NVD 只有分数、cvelistV5 只有向量：不允许混搭，
	// 优先选择"同时具备 score 与 vector"的最佳来源。
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score: f64(7.5),
		}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(9.8),
			CVSSv3Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		}},
	})
	if got.CVSSv3Score == nil || *got.CVSSv3Score != 9.8 {
		t.Fatalf("CVSSv3Score = %v, 期望 9.8（来自 cvelistv5）", got.CVSSv3Score)
	}
	if got.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" {
		t.Fatalf("CVSSv3Vector = %q, 期望与分数同源的 cvelistv5 向量", got.CVSSv3Vector)
	}

	// 两个来源都只有分数（都缺向量）：取 CVSS 优先级更高的来源（NVD），
	// 分数与（空）向量仍同源。
	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{CVSSv3Score: f64(7.5)}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{CVSSv3Score: f64(9.8)}},
	})
	if got.CVSSv3Score == nil || *got.CVSSv3Score != 7.5 {
		t.Fatalf("CVSSv3Score = %v, 期望 7.5（NVD 的 CVSS 优先级更高）", got.CVSSv3Score)
	}
	if got.CVSSv3Vector != "" {
		t.Fatalf("CVSSv3Vector = %q, 期望空串（不得跨源取向量）", got.CVSSv3Vector)
	}
}

// TestMergeVulnerability_ExplicitPriorityAffectsCVSS 断言显式 SourcePriority 参与 CVSS 选择。
func TestMergeVulnerability_ExplicitPriorityAffectsCVSS(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(7.5),
			CVSSv3Vector: "nvd 向量",
		}},
		{Source: "osv", SourceID: "OSV-2024-1", SourcePriority: 100, Vulnerability: domain.Vulnerability{
			CVSSv3Score:  f64(5.3),
			CVSSv3Vector: "osv 向量",
		}},
	})
	if got.CVSSv3Score == nil || *got.CVSSv3Score != 5.3 {
		t.Fatalf("CVSSv3Score = %v, 期望 5.3（显式优先级最高）", got.CVSSv3Score)
	}
	if got.CVSSv3Vector != "osv 向量" {
		t.Fatalf("CVSSv3Vector = %q, 期望 %q（与分数同源）", got.CVSSv3Vector, "osv 向量")
	}
}

// TestMergeVulnerability_NoPointerAliasing 断言输出不与入参共享指针。
func TestMergeVulnerability_NoPointerAliasing(t *testing.T) {
	published := tm("2024-05-01T00:00:00Z")
	modified := tm("2024-06-01T00:00:00Z")
	score := 9.8
	rec := domain.SourceRecord{
		Source:   "nvd",
		SourceID: "CVE-2024-0001",
		Vulnerability: domain.Vulnerability{
			CVSSv3Score:  &score,
			CVSSv3Vector: "nvd 向量",
			PublishedAt:  published,
			ModifiedAt:   modified,
		},
	}
	got := etl.MergeVulnerability([]domain.SourceRecord{rec})

	// 修改入参指向的值，结果不应受影响。
	score = 1.0
	*published = *tm("1999-01-01T00:00:00Z")
	*modified = *tm("1999-01-01T00:00:00Z")

	if got.CVSSv3Score == nil || *got.CVSSv3Score != 9.8 {
		t.Fatalf("CVSSv3Score = %v, 期望 9.8（不应被入参修改污染）", got.CVSSv3Score)
	}
	if got.PublishedAt == nil || !got.PublishedAt.Equal(*tm("2024-05-01T00:00:00Z")) {
		t.Fatalf("PublishedAt = %v, 期望 2024-05-01（不应被入参修改污染）", got.PublishedAt)
	}
	if got.ModifiedAt == nil || !got.ModifiedAt.Equal(*tm("2024-06-01T00:00:00Z")) {
		t.Fatalf("ModifiedAt = %v, 期望 2024-06-01（不应被入参修改污染）", got.ModifiedAt)
	}
}

// TestMergeVulnerability_PrimaryIDNormalized 断言 primary_id 大小写归一。
func TestMergeVulnerability_PrimaryIDNormalized(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cvelistv5", SourceID: "cve-2024-0001"},
	})
	if got.PrimaryID != "CVE-2024-0001" {
		t.Fatalf("PrimaryID = %q, 期望 CVE-2024-0001", got.PrimaryID)
	}

	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "cnnvd", SourceID: " cnnvd-2024-0002 "},
	})
	if got.PrimaryID != "CNNVD-2024-0002" {
		t.Fatalf("PrimaryID = %q, 期望 CNNVD-2024-0002", got.PrimaryID)
	}

	got = etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "osv", SourceID: "GHSA-xxx"},
	})
	if got.PrimaryID != "GHSA-xxx" {
		t.Fatalf("PrimaryID = %q, 期望 GHSA-xxx", got.PrimaryID)
	}
}

// TestMergeVulnerability_RefURLsCaseInsensitive 断言参考链接去重大小写不敏感。
func TestMergeVulnerability_RefURLsCaseInsensitive(t *testing.T) {
	got := etl.MergeVulnerability([]domain.SourceRecord{
		{Source: "nvd", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			RefURLs: []string{"https://Example.com/A"},
		}},
		{Source: "cvelistv5", SourceID: "CVE-2024-0001", Vulnerability: domain.Vulnerability{
			RefURLs: []string{"https://example.com/a"},
		}},
	})
	if len(got.RefURLs) != 1 {
		t.Fatalf("RefURLs = %v, 期望大小写不敏感去重后只剩 1 条", got.RefURLs)
	}
}

// TestMergeAffected_AlignsWithDatabaseUniqueKey 断言输出与数据库唯一键口径一致：
// version_range_raw 恒非空，且 source 不同的两条记录不会被互相覆盖。
func TestMergeAffected_AlignsWithDatabaseUniqueKey(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", VersionStart: "1.0.0", VersionEnd: "2.0.0", RangeKind: "semver"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "osv", Vendor: "f5", Product: "nginx", VersionStart: "1.0.0", VersionEnd: "2.0.0", RangeKind: "semver"},
	}
	got := etl.MergeAffected(existing, incoming)

	if len(got) != 2 {
		t.Fatalf("source 不同的两条记录不应互相覆盖, 实际 %d 条: %+v", len(got), got)
	}
	keys := map[string]bool{}
	for _, p := range got {
		if p.VersionRangeRaw == "" {
			t.Fatalf("VersionRangeRaw 必须非空: %+v", p)
		}
		key := p.Source + "|" + p.Vendor + "|" + p.Product + "|" + p.VersionRangeRaw
		if keys[key] {
			t.Fatalf("唯一键重复: %q", key)
		}
		keys[key] = true
	}
	if got[0].Source != "nvd" || got[1].Source != "osv" {
		t.Fatalf("source 应保持区分: %+v", got)
	}
}

// TestMergeAffected_NormalizesVendorProduct 断言 vendor / product 归一化小写。
func TestMergeAffected_NormalizesVendorProduct(t *testing.T) {
	got := etl.MergeAffected(nil, []domain.AffectedProduct{
		{Source: "NVD", Vendor: " F5 Networks ", Product: "NGINX", VersionRangeRaw: ">=1.0.0"},
	})
	if len(got) != 1 {
		t.Fatalf("应只有 1 条, 实际 %d 条", len(got))
	}
	if got[0].Vendor != "f5 networks" || got[0].Product != "nginx" {
		t.Fatalf("vendor/product 未归一化: %+v", got[0])
	}
	if got[0].Source != "nvd" {
		t.Fatalf("source 未归一化: %+v", got[0])
	}
}

// TestMergeAffected_FallbackKeyIdempotent 断言兜底键稳定且合并幂等。
func TestMergeAffected_FallbackKeyIdempotent(t *testing.T) {
	rec := []domain.AffectedProduct{
		{Source: "osv", Vendor: "nodejs", Product: "node", VersionStart: "1.0.0", VersionEnd: "2.0.0"},
	}
	first := etl.MergeAffected(nil, rec)
	if len(first) != 1 {
		t.Fatalf("应只有 1 条, 实际 %d 条", len(first))
	}
	if first[0].VersionRangeRaw == "" {
		t.Fatal("VersionRangeRaw 必须非空")
	}

	second := etl.MergeAffected(first, rec)
	if len(second) != 1 {
		t.Fatalf("再次合并后应仍只有 1 条, 实际 %d 条", len(second))
	}
	if second[0].VersionRangeRaw != first[0].VersionRangeRaw {
		t.Fatalf("兜底键不稳定: %q vs %q", first[0].VersionRangeRaw, second[0].VersionRangeRaw)
	}

	// 三字段皆空时使用明确的兜底常量。
	empty := etl.MergeAffected(nil, []domain.AffectedProduct{{Source: "osv", Vendor: "nodejs", Product: "node"}})
	if len(empty) != 1 || empty[0].VersionRangeRaw != domain.UnspecifiedVersionRangeRaw {
		t.Fatalf("三字段皆空时应回填 %q, 实际 %+v", domain.UnspecifiedVersionRangeRaw, empty)
	}
}

// TestMergeAffected_MergesLastAffected 覆盖 spec §6.5 的 last_affected 语义：
// 该字段参与受影响产品的合并（空值不被空覆盖，非空值可补齐缺失字段）。
func TestMergeAffected_MergesLastAffected(t *testing.T) {
	base := domain.AffectedProduct{
		Source:          "osv",
		Vendor:          "example",
		Product:         "pkg",
		RangeKind:       "semver",
		VersionStart:    "1.0.0",
		VersionRangeRaw: ">=1.0.0",
	}
	withLast := base
	withLast.LastAffected = "1.5.0"

	out := etl.MergeAffected([]domain.AffectedProduct{base}, []domain.AffectedProduct{withLast})
	if len(out) != 1 {
		t.Fatalf("合并后受影响产品数量 = %d，期望 1", len(out))
	}
	if out[0].LastAffected != "1.5.0" {
		t.Errorf("LastAffected = %q，期望 %q", out[0].LastAffected, "1.5.0")
	}
}

// TestMergeAffected_KeyFieldsAreDistinct 锁定 affectedKey 的字段构成：
// 去重键由 source|vendor|product|version_range_raw 四段构成，
// 只在某一维度不同的两条记录不得被合并成一条。
//
// 这条用例是"少拼一段字段"的回归防线：若 affectedKey 漏掉任一段，
// 对应维度就会误判为重复，用例必然失败。
func TestMergeAffected_KeyFieldsAreDistinct(t *testing.T) {
	base := domain.AffectedProduct{
		Source:          "osv",
		Vendor:          "example",
		Product:         "pkg",
		VersionRangeRaw: ">=1.0.0",
	}
	withSource := base
	withSource.Source = "nvd"
	withVendor := base
	withVendor.Vendor = "other-vendor"
	withProduct := base
	withProduct.Product = "other-pkg"
	withRange := base
	withRange.VersionRangeRaw = ">=2.0.0"

	cases := []struct {
		name   string
		first  domain.AffectedProduct
		second domain.AffectedProduct
	}{
		{"source 不同", base, withSource},
		{"vendor 不同", base, withVendor},
		{"product 不同", base, withProduct},
		{"version_range_raw 不同", base, withRange},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := etl.MergeAffected(
				[]domain.AffectedProduct{tc.first},
				[]domain.AffectedProduct{tc.second},
			)
			if len(got) != 2 {
				t.Fatalf("仅 %s 不同不应被合并，实际得到 %d 条: %+v", tc.name, len(got), got)
			}
		})
	}
}

// TestMergeAffected_FallbackKeyDistinguishesLastAffected 断言：
// version_start / version_end 相同但 last_affected 不同的两条记录不得合并，
// 否则后者的上界标志会丢失（这是 7 段兜底键纳入 last_affected 的原因）。
func TestMergeAffected_FallbackKeyDistinguishesLastAffected(t *testing.T) {
	base := domain.AffectedProduct{
		Source:       "osv",
		Vendor:       "example",
		Product:      "pkg",
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	withLast := base
	withLast.LastAffected = "1.5.0"

	got := etl.MergeAffected(
		[]domain.AffectedProduct{base},
		[]domain.AffectedProduct{withLast},
	)
	if len(got) != 2 {
		t.Fatalf("last_affected 不同的两条记录不应被合并，实际得到 %d 条: %+v", len(got), got)
	}
	seen := map[string]bool{}
	for _, p := range got {
		seen[p.LastAffected] = true
	}
	if !seen[""] || !seen["1.5.0"] {
		t.Fatalf("两条记录的 last_affected 应各自保留: %+v", got)
	}
}

// TestMergeAffected_FallbackKeyDistinguishesEndInclusive 断言：
// version_start / version_end 相同但 version_end_inclusive 不同的两条记录不得合并，
// 否则后者的端点语义标志会丢失。
func TestMergeAffected_FallbackKeyDistinguishesEndInclusive(t *testing.T) {
	base := domain.AffectedProduct{
		Source:       "osv",
		Vendor:       "example",
		Product:      "pkg",
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	withInclusive := base
	withInclusive.VersionEndInclusive = true

	got := etl.MergeAffected(
		[]domain.AffectedProduct{base},
		[]domain.AffectedProduct{withInclusive},
	)
	if len(got) != 2 {
		t.Fatalf("version_end_inclusive 不同的两条记录不应被合并，实际得到 %d 条: %+v", len(got), got)
	}

	// 端点标志相同时仍应合并为一条（保证兜底键不过度区分）。
	same := etl.MergeAffected(
		[]domain.AffectedProduct{withInclusive},
		[]domain.AffectedProduct{withInclusive},
	)
	if len(same) != 1 {
		t.Fatalf("端点标志相同的两条记录应合并为 1 条，实际得到 %d 条: %+v", len(same), same)
	}
}

// TestMergeAffected_CrossVulnerabilityMisMerge 固化"跨漏洞传入会误去重"这一调用契约事实：
// 去重键不含 vulnerability_id（它是隐含的外层上下文），
// 因此把漏洞 A 的 existing 与漏洞 B 的 incoming 一起传入时会被判为重复，
// 后者的 CPE 等字段被前者覆盖而丢失。
//
// 调用方契约见 MergeAffected 的注释：Task 5 的入库层必须按漏洞逐个调用。
// 本用例记录当前行为，防止实现漂移时无人察觉；若将来把 vulnerability_id
// 纳入去重键，需要同步修改本用例与 MergeAffected 的注释。
func TestMergeAffected_CrossVulnerabilityMisMerge(t *testing.T) {
	existing := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "example", Product: "pkg", VersionRangeRaw: ">=1.0.0", CPE: "cpe:/a:example:pkg"},
	}
	incoming := []domain.AffectedProduct{
		{Source: "nvd", Vendor: "example", Product: "pkg", VersionRangeRaw: ">=1.0.0", CPE: "cpe:/a:example:other"},
	}

	got := etl.MergeAffected(existing, incoming)
	if len(got) != 1 {
		t.Fatalf("跨漏洞传入当前会被误判为重复，期望合并为 1 条，实际 %d 条: %+v", len(got), got)
	}
	if got[0].CPE != "cpe:/a:example:pkg" {
		t.Fatalf("现有记录的 CPE 应被保留（后者字段被覆盖），实际 %q", got[0].CPE)
	}
}
