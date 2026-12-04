package version

import (
	"testing"

	"github.com/diting/diting/internal/domain"
)

// TestMatch_Exact 精确匹配：VersionExact 非空时，归一后相等即命中，不等即不命中。
func TestMatch_Exact(t *testing.T) {
	p := domain.AffectedProduct{VersionExact: "1.2.3"}

	cases := []struct {
		name    string
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"完全相等", "1.2.3", KindExact, true},
		{"带前导 v", "v1.2.3", KindExact, true},
		{"带前导大写 V 与空白", "  V1.2.3  ", KindExact, true},
		{"不同版本", "1.2.4", KindNone, false},
		{"更小的版本", "1.2.2", KindNone, false},
		{"子串不相等", "1.2.30", KindNone, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_SemverRange semver 区间：>= start 且 < end（end 可配置为含），start 可配置为独占。
func TestMatch_SemverRange(t *testing.T) {
	openEnd := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	closedEnd := domain.AffectedProduct{
		RangeKind:           "semver",
		VersionStart:        "1.0.0",
		VersionEnd:          "2.0.0",
		VersionEndInclusive: true,
	}
	exclusiveStart := domain.AffectedProduct{
		RangeKind:             "semver",
		VersionStart:          "1.0.0",
		VersionStartExclusive: true,
		VersionEnd:            "2.0.0",
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"区间内命中", openEnd, "1.5.0", KindRange, true},
		{"等于下界命中（下界含）", openEnd, "1.0.0", KindRange, true},
		{"等于上界不命中（上界不含）", openEnd, "2.0.0", KindNone, false},
		{"低于下界不命中", openEnd, "0.9.0", KindNone, false},
		{"上界含时等于上界命中", closedEnd, "2.0.0", KindRange, true},
		{"上界含时超上界仍不命中", closedEnd, "2.0.1", KindNone, false},
		{"下界独占时等于下界不命中", exclusiveStart, "1.0.0", KindNone, false},
		{"下界独占时区间内仍命中", exclusiveStart, "1.0.1", KindRange, true},
		{"带 v 前缀在区间内", openEnd, "v1.5.0", KindRange, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, c.p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_CPERange cpe 区间：一律点分段比较（数值段按数值），不套用 semver 预发布规则。
func TestMatch_CPERange(t *testing.T) {
	p := domain.AffectedProduct{
		RangeKind:    "cpe",
		VersionStart: "1.2",
		VersionEnd:   "1.10",
	}

	cases := []struct {
		name    string
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"区间内命中", "1.9", KindRange, true},
		{"等于上界不命中（1.10 > 1.9）", "1.10", KindNone, false},
		{"等于下界命中（下界含）", "1.2", KindRange, true},
		{"低于下界不命中", "1.1.9", KindNone, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_Unknown 版本信息不足：range_kind=unknown、query 为空、query 无法解析为可比版本。
// 此时 matched=false 表示"调用方不过滤"（Review Focus 第 2 条）。
func TestMatch_Unknown(t *testing.T) {
	unknownKind := domain.AffectedProduct{
		RangeKind:    "unknown",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	semverRange := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"range_kind 为 unknown", unknownKind, "1.5.0", KindUnknown, false},
		{"query 无法解析", semverRange, "abc", KindUnknown, false},
		{"query 为空串", semverRange, "", KindUnknown, false},
		{"query 为纯空白", semverRange, "   ", KindUnknown, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, c.p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestNormalize 归一化：trim 空白并去掉一个前导 v/V。
func TestNormalize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{" v1.2.3 ", "1.2.3"},
		{"1.2.3 ", "1.2.3"},
		{"", ""},
		{"   ", ""},
		{"V1.2.3", "1.2.3"},
		{"v1.2.3", "1.2.3"},
		{"vv1.2", "v1.2"},
		{"1.2.3", "1.2.3"},
	}

	for _, c := range cases {
		if got := Normalize(c.in); got != c.want {
			t.Fatalf("Normalize(%q) = %q，期望 %q", c.in, got, c.want)
		}
	}
}

// TestCompare_PointSegments 点分段比较：数值段按数值、缺失段补 0、其余按字典序。
func TestCompare_PointSegments(t *testing.T) {
	cases := []struct {
		a    string
		b    string
		want int
	}{
		{"1.10", "1.9", 1},
		{"1.2", "1.2.1", -1},
		{"1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"2.0", "10.0", -1},
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
	}

	for _, c := range cases {
		got := Compare(c.a, c.b)
		if got != c.want {
			t.Fatalf("Compare(%q, %q) = %d，期望 %d", c.a, c.b, got, c.want)
		}
		if rev := Compare(c.b, c.a); rev != -c.want {
			t.Fatalf("Compare(%q, %q) = %d，期望 %d（反对称性）", c.b, c.a, rev, -c.want)
		}
	}
}

// TestMatch_EmptyBounds 端点为空表示该侧无界。
func TestMatch_EmptyBounds(t *testing.T) {
	noBounds := domain.AffectedProduct{RangeKind: "semver"}
	onlyEnd := domain.AffectedProduct{RangeKind: "semver", VersionEnd: "2.0.0"}
	onlyStart := domain.AffectedProduct{RangeKind: "semver", VersionStart: "1.0.0"}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"两侧都无界则命中", noBounds, "1.0.0", KindRange, true},
		{"仅有上界：低于上界命中", onlyEnd, "1.0.0", KindRange, true},
		{"仅有上界：高于上界不命中", onlyEnd, "3.0.0", KindNone, false},
		{"仅有下界：高于下界命中", onlyStart, "1.0.0", KindRange, true},
		{"仅有下界：低于下界不命中", onlyStart, "0.5.0", KindNone, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, c.p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_PereleaseSemver 预发布版本：semver 语义下 1.0.0-rc1 < 1.0.0。
func TestMatch_PereleaseSemver(t *testing.T) {
	stableRange := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	rcRange := domain.AffectedProduct{
		RangeKind:           "semver",
		VersionStart:        "1.0.0-rc1",
		VersionEnd:          "1.0.0",
		VersionEndInclusive: true,
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"预发布版本低于正式版下界，故不命中", stableRange, "1.0.0-rc1", KindNone, false},
		{"正式版命中", stableRange, "1.0.0", KindRange, true},
		{"下界本身为预发布且等于时命中", rcRange, "1.0.0-rc1", KindRange, true},
		{"正式版命中（含上界）", rcRange, "1.0.0", KindRange, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, c.p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_ExactAndRangeBothPresent 同时存在精确版本与区间时，精确匹配优先。
func TestMatch_ExactAndRangeBothPresent(t *testing.T) {
	p := domain.AffectedProduct{
		VersionExact: "1.2.3",
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}

	cases := []struct {
		name    string
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"命中精确版本", "1.2.3", KindExact, true},
		{"精确版本优先，区间内其它版本不再命中", "1.5.0", KindNone, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotK, gotHit := Match(c.query, p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q) = (%q, %v)，期望 (%q, %v)", c.query, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}
