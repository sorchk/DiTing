package cvss

import (
	"math"
	"testing"
)

// TestParseV3Vector_SeverityBands 覆盖评分区间映射。
func TestParseV3Vector_SeverityBands(t *testing.T) {
	cases := []struct {
		name      string
		vector    string
		wantScore float64
		wantSev   string
	}{
		{
			name:      "全 HIGH 的经典向量",
			vector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			wantScore: 9.8,
			wantSev:   "critical",
		},
		{
			name:      "全 NONE 得 0 分",
			vector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			wantScore: 0,
			wantSev:   "unknown",
		},
		{
			name:      "中分属于 medium",
			vector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
			wantScore: 5.3,
			wantSev:   "medium",
		},
		{
			name:      "低分属于 low",
			vector:    "CVSS:3.1/AV:L/AC:L/PR:H/UI:R/S:U/C:L/I:N/A:N",
			wantScore: 2.0,
			wantSev:   "low",
		},
		{
			name:      "影响为 0 时分数为 0 且等级 unknown",
			vector:    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",
			wantScore: 0,
			wantSev:   "unknown",
		},
		{
			name:      "7.5 属于 high",
			vector:    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			wantScore: 7.5,
			wantSev:   "high",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			score, sev, err := ParseV3Vector(tc.vector)
			if err != nil {
				t.Fatalf("解析失败：%v", err)
			}
			if math.Abs(score-tc.wantScore) > 0.001 {
				t.Errorf("分数 = %v，期望 %v", score, tc.wantScore)
			}
			if sev != tc.wantSev {
				t.Errorf("等级 = %q，期望 %q", sev, tc.wantSev)
			}
		})
	}
}

// TestParseV3Vector_ScopeChanged 覆盖 Scope=Changed 的另一套公式（ISS 7.52 与 PR 表不同）。
func TestParseV3Vector_ScopeChanged(t *testing.T) {
	score, sev, err := ParseV3Vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if score != 10 {
		t.Errorf("分数 = %v，期望 10", score)
	}
	if sev != "critical" {
		t.Errorf("等级 = %q，期望 critical", sev)
	}
}

// TestParseV3Vector_TemporalIgnored Temporal / Environmental 指标不参与 base score。
func TestParseV3Vector_TemporalIgnored(t *testing.T) {
	base := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	withTemporal := base + "/E:F/RL:O/RC:C"
	score1, _, err := ParseV3Vector(base)
	if err != nil {
		t.Fatalf("基准向量解析失败：%v", err)
	}
	score2, _, err := ParseV3Vector(withTemporal)
	if err != nil {
		t.Fatalf("带 Temporal 的向量解析失败：%v", err)
	}
	if math.Abs(score1-score2) > 0.0001 {
		t.Errorf("带 Temporal 指标后分数变了：%v → %v", score1, score2)
	}
}

// TestParseV3Vector_MissingMetric 缺 Base 组必需指标 → 报错（不得臆造 0 分）。
func TestParseV3Vector_MissingMetric(t *testing.T) {
	cases := []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",         // 缺 A
		"CVSS:3.1/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",          // 缺 AV
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F", // 合法
	}
	if _, _, err := ParseV3Vector(cases[0]); err == nil {
		t.Error("缺 A 指标应返回错误")
	}
	if _, _, err := ParseV3Vector(cases[1]); err == nil {
		t.Error("缺 AV 指标应返回错误")
	}
	if _, _, err := ParseV3Vector(cases[2]); err != nil {
		t.Errorf("带 Temporal 的合法向量不应报错：%v", err)
	}
}

// TestParseV3Vector_InvalidValues 非法指标取值 → 报错。
func TestParseV3Vector_InvalidValues(t *testing.T) {
	cases := []string{
		"CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:X/I:H/A:H",
		"not-a-vector",
		"",
	}
	for _, v := range cases {
		if _, _, err := ParseV3Vector(v); err == nil {
			t.Errorf("非法向量 %q 应返回错误", v)
		}
	}
}

// TestParseKind_V4Detected v4 向量串可识别，但不算分数。
func TestParseKind_V4Detected(t *testing.T) {
	kind, _, err := ParseKind("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	if err != nil {
		t.Fatalf("识别 v4 向量串失败：%v", err)
	}
	if kind != KindV4 {
		t.Errorf("版本 = %q，期望 %q", kind, KindV4)
	}
	if _, _, err := ParseV3Vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"); err == nil {
		t.Error("v4 向量串不应由 ParseV3Vector 算出分数")
	}
}

// TestSeverityForScore 覆盖评分到等级的映射边界。
func TestSeverityForScore(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0, "unknown"},
		{0.1, "low"},
		{3.9, "low"},
		{4.0, "medium"},
		{6.9, "medium"},
		{7.0, "high"},
		{8.9, "high"},
		{9.0, "critical"},
		{10, "critical"},
	}
	for _, tc := range cases {
		if got := SeverityForScore(tc.score); got != tc.want {
			t.Errorf("SeverityForScore(%v) = %q，期望 %q", tc.score, got, tc.want)
		}
	}
}
