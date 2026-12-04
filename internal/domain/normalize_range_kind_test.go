package domain

import "testing"

// TestNormalizeRangeKind 锁定版本区间语义的归一口径：
// 合法值小写化、大小写混写视为合法、空串与脏值回落 unknown。
func TestNormalizeRangeKind(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"semver", "semver"},
		{"cpe", "cpe"},
		{"unknown", "unknown"},
		{"SemVer", "semver"},
		{"CPE", "cpe"},
		{"  semver  ", "semver"},
		{"", "unknown"},
		{"   ", "unknown"},
		{"weird", "unknown"},
		{"sem ver", "unknown"},
	}
	for _, c := range cases {
		if got := NormalizeRangeKind(c.in); got != c.want {
			t.Errorf("NormalizeRangeKind(%q) = %q, 期望 %q", c.in, got, c.want)
		}
	}
}

// TestNormalizeRangeKind_EmptyBecomesUnknown 确认空串回落 unknown，
// 从而在版本匹配里被当作"版本信息不足"（不过滤）而非明确不命中。
func TestNormalizeRangeKind_EmptyBecomesUnknown(t *testing.T) {
	if got := NormalizeRangeKind(""); got != string(RangeKindUnknown) {
		t.Fatalf("NormalizeRangeKind(\"\") = %q, 期望 %q", got, string(RangeKindUnknown))
	}
}
