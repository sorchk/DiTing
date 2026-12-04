package etl

import (
	"slices"
	"testing"

	"github.com/diting/diting/internal/domain"
)

// TestCanonicalPrimaryID 锁定库内规范 ID 的计算口径（Important-F2）。
//
// 规范 ID 是 vulnerabilities.primary_id 的取值，也是唯一键：
//   - 记录自报 primary_id 时直接用它（经 domain.NormalizePrimaryID 归一）；
//   - primary_id 为空时回落 source_id，但必须**按 ID 家族区分**：
//     全局唯一家族（CVE/CNNVD/CNVD/GHSA/OSV/AVD）直接回落为 source_id；
//     源内局部编号（纯数字、短编号）回落为 "<source>:<source_id>"，
//     加源命名空间，避免跨源同号被静默合并成一条不相干的漏洞。
//
// 本文件是包内测试（package etl），因为 canonicalPrimaryID 是入库层的内部函数。
func TestCanonicalPrimaryID(t *testing.T) {
	cases := []struct {
		name string
		rec  domain.SourceRecord
		want string
	}{
		{
			name: "记录自报 primary_id 时直接采用",
			rec: domain.SourceRecord{
				Source:        "nvd",
				SourceID:      "12345",
				Vulnerability: domain.Vulnerability{PrimaryID: "CVE-2024-9001"},
			},
			want: "CVE-2024-9001",
		},
		{
			name: "primary_id 为空且 source_id 是全局唯一家族时直接回落",
			rec: domain.SourceRecord{
				Source:   "osv",
				SourceID: "CVE-2024-9001",
			},
			want: "CVE-2024-9001",
		},
		{
			name: "primary_id 为空且 source_id 是源内局部编号时加源命名空间",
			rec: domain.SourceRecord{
				Source:   "srca",
				SourceID: "12345",
			},
			want: "srca:12345",
		},
		{
			name: "不同来源的同号局部编号得到不同的规范 ID",
			rec: domain.SourceRecord{
				Source:   "SRCB",
				SourceID: "12345",
			},
			want: "srcb:12345",
		},
		{
			name: "primary_id 与 source_id 都为空时没有可用主键",
			rec:  domain.SourceRecord{Source: "srca"},
			want: "",
		},
		{
			name: "来源为空且只有源内局部编号时没有可用主键",
			rec: domain.SourceRecord{
				SourceID: "12345",
			},
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := canonicalPrimaryID(tc.rec); got != tc.want {
				t.Fatalf("canonicalPrimaryID = %q，期望 %q", got, tc.want)
			}
		})
	}
}

// TestCanonicalPrimaryID_IsDeterministic 确认同一条记录重复同步得到同一个规范 ID：
// 规范 ID 是唯一键的载体，必须是确定性函数，不能含时间戳、随机数等易变成分。
func TestCanonicalPrimaryID_IsDeterministic(t *testing.T) {
	rec := domain.SourceRecord{Source: "srca", SourceID: "12345"}
	first := canonicalPrimaryID(rec)
	for i := 0; i < 5; i++ {
		if got := canonicalPrimaryID(rec); got != first {
			t.Fatalf("第 %d 次 canonicalPrimaryID = %q，期望与首次一致 %q", i+1, got, first)
		}
	}
}

// TestMergeVulnerability_PrimaryIDIsNotDBCanonicalID 锁定两者的口径差异（Minor-1）：
//
// MergeVulnerability 输出的 PrimaryID 是"字段合并阶段挑出的 ID 候选"，
// 它会把 source_id 一起纳入候选（Task 4 已验收的契约），
// 因此**不是库内规范 ID**，入库层不得用它做身份决策；
// 库内规范 ID 由入库层的 canonicalPrimaryID 计算。
func TestMergeVulnerability_PrimaryIDIsNotDBCanonicalID(t *testing.T) {
	rec := domain.SourceRecord{Source: "srca", SourceID: "12345"}

	// 合并阶段：只有 source_id 时，MergeVulnerability 的 PrimaryID 取到该 source_id。
	merged := MergeVulnerability([]domain.SourceRecord{rec})
	if merged.PrimaryID != "12345" {
		t.Fatalf("MergeVulnerability 的 PrimaryID = %q，期望 %q", merged.PrimaryID, "12345")
	}

	// 入库层：库内规范 ID 由 canonicalPrimaryID 另行计算，对源内局部编号加源命名空间。
	// 两者口径不同正是 Minor-1 的语义：入库层不得拿合并阶段的 PrimaryID 做身份决策。
	if canonical := canonicalPrimaryID(rec); canonical == merged.PrimaryID {
		t.Fatalf("库内规范 ID = %q，与合并阶段 PrimaryID 相同，无法区分两套口径", canonical)
	}
}

// TestIdentityCandidates_SourceIDNamespacedForm 固化 sourceID 通道的命名空间候选口径
// （Minor-3-5）。
//
// sourceID 通道只允许匹配**同一 source** 的行，它承担的是"同源同号"的命中：
//   - 源内局部编号（"12345"）落库后的规范形态是 "<source>:<12345>"，
//     因此候选里必须带命名空间形态，否则库里明明存着 "osv:12345"，
//     同源通道却只拿 "12345" 去比，永远命不中 —— 这一条分支不可删。
//   - 全局唯一家族编号（"GO-2021-0001"）落库后的规范形态是**裸编号**，
//     "<source>:<编号>" 这种形态库里不存在，加了也是永不命中的死候选，
//     因此这一条分支也不能改成无条件追加。
//
// 两条断言分别锁住"该加的加"和"不该加的不加"：
// 删掉分支（改为无条件追加）→ 第一条断言之外，"不该加"那条先失败；
// 删掉分支（整段删除）→ "该加"那条失败。
func TestIdentityCandidates_SourceIDNamespacedForm(t *testing.T) {
	t.Run("源内局部编号必须带命名空间形态", func(t *testing.T) {
		rec := domain.SourceRecord{Source: "osv", SourceID: "12345"}
		_, sourceID, _ := identityCandidates(rec)
		if !slices.Contains(sourceID, "12345") {
			t.Errorf("sourceID 候选 %v 缺少裸编号 %q", sourceID, "12345")
		}
		if !slices.Contains(sourceID, "osv:12345") {
			t.Errorf("sourceID 候选 %v 缺少命名空间形态 %q", sourceID, "osv:12345")
		}
	})

	t.Run("全局唯一家族编号不加命名空间形态", func(t *testing.T) {
		rec := domain.SourceRecord{Source: "osv", SourceID: "GO-2021-0001"}
		_, sourceID, _ := identityCandidates(rec)
		if !slices.Contains(sourceID, "GO-2021-0001") {
			t.Errorf("sourceID 候选 %v 缺少裸编号 %q", sourceID, "GO-2021-0001")
		}
		if slices.Contains(sourceID, "osv:GO-2021-0001") {
			t.Errorf("sourceID 候选 %v 不该包含命名空间形态 %q（库里存的是裸编号）",
				sourceID, "osv:GO-2021-0001")
		}
	})

	t.Run("退化家族编号按源内局部编号处理", func(t *testing.T) {
		rec := domain.SourceRecord{Source: "srca", SourceID: "CVE-"}
		_, sourceID, _ := identityCandidates(rec)
		if !slices.Contains(sourceID, "srca:CVE-") {
			t.Errorf("sourceID 候选 %v 缺少命名空间形态 %q", sourceID, "srca:CVE-")
		}
	})
}

// TestIdentityCandidates_ReferencedNamespacedForms 固化 referenced 通道的候选口径
// （Minor-3-2）。
//
// referenced 是唯一的跨来源合并通道：参考链接里解析出的编号要能命中
// 库内**命名空间形态**的规范 ID（"<来源>:<编号>"），
// 否则显式跨源链接失效（同一 advisory 在库里落成两行）。
//
// 候选必须同时包含：
//   - 裸编号（"<编号>"）；
//   - 当前来源的命名空间形态（"<当前源>:<编号>"）；
//   - 受控来源集合里其它来源的命名空间形态（"<其它源>:<编号>"）——
//     参考链接只给出裸编号，不给出它是哪个来源的编号，
//     指向**另一来源**的编号时只能靠受控来源集合展开。
func TestIdentityCandidates_ReferencedNamespacedForms(t *testing.T) {
	rec := domain.SourceRecord{
		Source:   "govuln",
		SourceID: "GV-1",
		Vulnerability: domain.Vulnerability{
			RefURLs: []string{"https://vuln.go.dev/ID/GO-2021-0001"},
		},
	}
	_, _, referenced := identityCandidates(rec)

	want := []string{
		"GO-2021-0001",        // 裸编号
		"govuln:GO-2021-0001", // 当前来源
		"osv:GO-2021-0001",    // 另一受控来源
		"nvd:GO-2021-0001",    // 另一受控来源
	}
	for _, w := range want {
		if !slices.Contains(referenced, w) {
			t.Errorf("referenced 候选 %v 缺少 %q", referenced, w)
		}
	}
}

// TestIDInTextPattern_MatchesRegisteredPrefixes 确认"从参考链接里解析公开编号"
// 与"哪些编号被当成全局唯一编号"是同一份前缀表（Minor-3-1 与 Minor-3-2 的共同前提）：
// 家族表认得的前缀，链接解析也必须认得。
func TestIDInTextPattern_MatchesRegisteredPrefixes(t *testing.T) {
	prefixes := domain.GlobalIDFamilyPrefixes()
	if len(prefixes) == 0 {
		t.Fatal("domain.GlobalIDFamilyPrefixes() 返回空，前缀表丢失")
	}
	for _, p := range prefixes {
		sample := p + "2024-0001"
		if !idInTextPattern.MatchString(sample) {
			t.Errorf("链接解析正则认不出已注册前缀 %q（样本 %q）", p, sample)
		}
	}

	// 反向：包名形态与纯数字不是公开漏洞编号，不该被解析成 referenced 候选。
	for _, bad := range []string{"npm:lodash", "pypi:Django", "12345"} {
		if idInTextPattern.MatchString(bad) {
			t.Errorf("链接解析正则不应匹配 %q", bad)
		}
	}

	// 冒号形态的编号（RHSA-2021:0001）必须整体解析出来，不能只解析前半段。
	if got := idInTextPattern.FindAllString("https://access.redhat.com/errata/RHSA-2021:0001", -1); len(got) != 1 || got[0] != "RHSA-2021:0001" {
		t.Errorf("RHSA 编号解析 = %v，期望 [RHSA-2021:0001]", got)
	}
}
