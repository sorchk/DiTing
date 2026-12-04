package etl

import (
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
