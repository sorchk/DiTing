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
		name string
		in   string
		want string
	}{
		{"前后空白 + 前导 v", " v1.2.3 ", "1.2.3"},
		{"尾部空白", "1.2.3 ", "1.2.3"},
		{"空串", "", ""},
		{"纯空白", "   ", ""},
		{"前导大写 V", "V1.2.3", "1.2.3"},
		{"前导小写 v", "v1.2.3", "1.2.3"},
		{"只剥一层 v", "vv1.2", "v1.2"},
		{"原样", "1.2.3", "1.2.3"},
		{"单独一个 v → 空串", "v", ""},
		{"单独一个大写 V → 空串", "V", ""},
		{"只剥一层：vv1.2.3 → v1.2.3", "vv1.2.3", "v1.2.3"},
		{"只剥一层：VV1.2.3 → V1.2.3", "VV1.2.3", "V1.2.3"},
		{"空白 + 单独 v → 空串", " v ", ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Normalize(c.in); got != c.want {
				t.Fatalf("Normalize(%q) = %q，期望 %q", c.in, got, c.want)
			}
		})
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

// TestCompare_NonNumericSegments 非数值段按字典序比较（点分段比较的回退分支）。
func TestCompare_NonNumericSegments(t *testing.T) {
	cases := []struct {
		a    string
		b    string
		want int
	}{
		{"1.0.a", "1.0.b", -1},
		{"1.0.b", "1.0.a", 1},
		{"1.0.a", "1.0.a", 0},
		{"1.0.rc1", "1.0.rc2", -1},
		{"1.0.1", "1.0.rc1", -1}, // 数值段与非数值段混合 → 字典序
	}

	for _, c := range cases {
		got := Compare(c.a, c.b)
		if got != c.want {
			t.Fatalf("Compare(%q, %q) = %d，期望 %d", c.a, c.b, got, c.want)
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

// TestMatch_UnparseableQuery 查询版本不可解析时必须返回 unknown（不过滤），
// 而不是"明确不命中"——否则会把实际受影响的产品错误过滤掉（Review Focus 第 2 条）。
func TestMatch_UnparseableQuery(t *testing.T) {
	semverRange := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0",
	}
	cpeRange := domain.AffectedProduct{
		RangeKind:    "cpe",
		VersionStart: "1.2",
		VersionEnd:   "1.10",
	}
	exactProduct := domain.AffectedProduct{VersionExact: "1.2.3"}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"首段非数字（abc123）", semverRange, "abc123", KindUnknown, false},
		{"首段非数字（v-rc）", semverRange, "v-rc", KindUnknown, false},
		{"含通配符段（1.x）— semver", semverRange, "1.x", KindUnknown, false},
		{"含通配符段（1.x）— cpe", cpeRange, "1.x", KindUnknown, false},
		{"含通配符段（1.X）— cpe", cpeRange, "1.X", KindUnknown, false},
		{"整串通配符（*）", semverRange, "*", KindUnknown, false},
		{"整串通配符（ANY）", semverRange, "ANY", KindUnknown, false},
		{"空格分隔的多值写法", semverRange, "1.2 - 1.8", KindUnknown, false},
		{"不可解析优先于精确版本不等", exactProduct, "abc", KindUnknown, false},
		{"可解析但与精确版本不等仍为 none", exactProduct, "1.2.4", KindNone, false},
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

// TestMatch_EndpointUnparseable 端点"存在但不可解析"时，整条判定降级为 unknown（不过滤），
// 不能把不可解析的端点当作真的无界（否则会造成假阳性命中）。
func TestMatch_EndpointUnparseable(t *testing.T) {
	badEnd := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "*",
	}
	badStart := domain.AffectedProduct{
		RangeKind:    "cpe",
		VersionStart: "x",
		VersionEnd:   "1.10",
	}
	badLast := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		LastAffected: "n/a",
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"上界不可解析：区间内也降级为 unknown", badEnd, "1.5.0", KindUnknown, false},
		{"下界不可解析：降级为 unknown", badStart, "1.5", KindUnknown, false},
		{"last_affected 不可解析：降级为 unknown", badLast, "1.5.0", KindUnknown, false},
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

// TestMatch_SemverFallbackToPointSegments semver 端点不是规范 semver 时，整个区间比较
// 退回点分段比较（整体退化，不是逐端退化）。
//
// 注意：x/mod/semver 把 "vMAJOR" / "vMAJOR.MINOR" 当作简写
// （Canonical("v1.0") == "v1.0.0"），因此 "1.0" 这类短版本**是可规范化的**；
// 真正不可规范化的是四段及以上（"1.2.3.4"）与非数字段写法。
func TestMatch_SemverFallbackToPointSegments(t *testing.T) {
	shortStart := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0", // 短版本：可规范化为 v1.0.0，仍走 semver
		VersionEnd:   "2.0.0",
	}
	nonCanonicalStart := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.2.3.4", // 四段版本，semver.Canonical 失败
		VersionEnd:   "2.0.0",
	}
	nonCanonicalEnd := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "1.2.3.4", // 四段版本，semver.Canonical 失败
	}
	canonical := domain.AffectedProduct{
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
		{"短版本下界（可规范化）：区间内命中", shortStart, "1.5", KindRange, true},
		{"短版本下界（可规范化）：低于下界不命中", shortStart, "0.5", KindNone, false},
		{"短版本下界（可规范化）：等于上界不命中", shortStart, "2.0.0", KindNone, false},
		{"非规范下界（四段）：点分段比较命中", nonCanonicalStart, "1.2.3.5", KindRange, true},
		{"非规范下界（四段）：点分段比较不命中（低于下界）", nonCanonicalStart, "1.2.3", KindNone, false},
		{"非规范上界：点分段比较命中", nonCanonicalEnd, "1.2.3", KindRange, true},
		{"非规范上界：点分段比较不命中", nonCanonicalEnd, "1.2.3.5", KindNone, false},
		{"规范端点走 semver：预发布低于正式版下界", canonical, "1.0.0-rc1", KindNone, false},
		{"非规范上界使整个区间退化为点分段：预发布按字典序反而大于下界", nonCanonicalEnd, "1.0.0-rc1", KindRange, true},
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

// TestMatch_LastAffected last_affected 视为 <= last 的含端点上界（spec §6.5）；
// 与 VersionEnd 同时存在时，有效上界取更严格的一个。
func TestMatch_LastAffected(t *testing.T) {
	onlyLast := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		LastAffected: "1.5.0",
	}
	lastStricter := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "2.0.0", // 不含
		LastAffected: "1.5.0", // 含，更严格
	}
	lastLooser := domain.AffectedProduct{
		RangeKind:    "semver",
		VersionStart: "1.0.0",
		VersionEnd:   "1.5.0", // 不含，更严格
		LastAffected: "2.0.0", // 含，更宽松
	}
	cpeLast := domain.AffectedProduct{
		RangeKind:    "cpe",
		VersionStart: "1.2",
		VersionEnd:   "1.10", // 不含
		LastAffected: "1.9",  // 含，更严格
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"仅有 last_affected：等于 last 命中（含端点）", onlyLast, "1.5.0", KindRange, true},
		{"仅有 last_affected：超过 last 不命中", onlyLast, "1.5.1", KindNone, false},
		{"仅有 last_affected：低于下界不命中", onlyLast, "0.9.0", KindNone, false},
		{"last_affected 更严格：等于 last 命中", lastStricter, "1.5.0", KindRange, true},
		{"last_affected 更严格：超过 last 不命中", lastStricter, "1.6.0", KindNone, false},
		{"last_affected 更宽松：仍以 version_end 为准（不含端点）", lastLooser, "1.5.0", KindNone, false},
		{"last_affected 更宽松：区间内命中", lastLooser, "1.4.0", KindRange, true},
		{"cpe 区间同样遵守 last_affected", cpeLast, "1.9", KindRange, true},
		{"cpe 区间超过 last_affected 不命中", cpeLast, "1.9.1", KindNone, false},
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

// TestMatch_ExactSameVersion version_exact 的比较口径与区间路径一致：
// 两端都可规范化为 semver → 按 semver 比较（预发布排在正式版之前）；
// 否则整体退化为点分段比较（Compare()==0 即同一版本）。
// 因此 "1.2" 与 "1.2.0" 视为同一版本，不会因写法差异误过滤掉受影响的产品。
func TestMatch_ExactSameVersion(t *testing.T) {
	cases := []struct {
		name    string
		exact   string
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"两段与三段：1.2 与 1.2.0 同一版本", "1.2", "1.2.0", KindExact, true},
		{"两段与三段（反向）：1.2.0 与 1.2 同一版本", "1.2.0", "1.2", KindExact, true},
		{"补零等价：1.2.3 与 1.2.3.0 同一版本", "1.2.3", "1.2.3.0", KindExact, true},
		{"补零等价（反向）：1.2.3.0 与 1.2.3 同一版本", "1.2.3.0", "1.2.3", KindExact, true},
		{"前导 v 归一后同一版本", "v1.2.3", "1.2.3", KindExact, true},
		{"完全相同", "1.2.3", "1.2.3", KindExact, true},
		{"1.2 与 1.2.3 不是同一版本（缺段按 0 补齐后不等）", "1.2", "1.2.3", KindNone, false},
		{"数值段不同", "1.2.3", "1.2.4", KindNone, false},
		{"数值段按数值比较（1.10 > 1.9）", "1.10.0", "1.9.0", KindNone, false},
		{"预发布排在正式版之前（exact 是预发布）", "1.2.3-rc1", "1.2.3", KindNone, false},
		{"预发布排在正式版之前（query 是预发布）", "1.2.3", "1.2.3-rc1", KindNone, false},
		{"两个相同的预发布版本", "1.2.3-rc1", "1.2.3-rc1", KindExact, true},
		{"不同的预发布版本", "1.2.3-rc1", "1.2.3-rc2", KindNone, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := domain.AffectedProduct{VersionExact: c.exact}
			gotK, gotHit := Match(c.query, p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q, {VersionExact:%q}) = (%q, %v)，期望 (%q, %v)",
					c.query, c.exact, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_ExactWhitespaceAndUnparseable VersionExact 带首尾空白 / 前导 v 时应命中；
// VersionExact 本身不可解析时返回 unknown（不过滤）。
func TestMatch_ExactWhitespaceAndUnparseable(t *testing.T) {
	cases := []struct {
		name    string
		exact   string
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"VersionExact 带首尾空白", " 1.2.3 ", "1.2.3", KindExact, true},
		{"VersionExact 带空白与前导 v", " v1.2.3 ", "1.2.3", KindExact, true},
		{"VersionExact 带首尾空白且段数不同", " 1.2 ", "1.2.0", KindExact, true},
		{"VersionExact 不可解析（abc）", "abc", "1.2.3", KindUnknown, false},
		{"VersionExact 不可解析（通配段 1.x）", "1.x", "1.2.3", KindUnknown, false},
		{"VersionExact 为空串：视为不存在，改走区间判定", "", "1.2.3", KindRange, true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := domain.AffectedProduct{VersionExact: c.exact, RangeKind: "semver", VersionStart: "1.0.0", VersionEnd: "2.0.0"}
			gotK, gotHit := Match(c.query, p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(%q, {VersionExact:%q}) = (%q, %v)，期望 (%q, %v)",
					c.query, c.exact, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_RangeKindUnrecognized range_kind 取值域为 "semver" / "cpe" / "unknown"
// （DB CHECK 约束）。大小写不规范的写法（"SemVer" / "CPE"）与其它未识别取值
// （"weird"）、空串一样按版本信息不足处理（不过滤）。
func TestMatch_RangeKindUnrecognized(t *testing.T) {
	cases := []struct {
		name      string
		rangeKind string
		wantK     Kind
		wantHit   bool
	}{
		{"对照：规范小写 semver", "semver", KindRange, true},
		{"对照：规范小写 cpe", "cpe", KindRange, true},
		{"大小写混写 SemVer", "SemVer", KindUnknown, false},
		{"全大写 SEMVER", "SEMVER", KindUnknown, false},
		{"大小写混写 CPE", "CPE", KindUnknown, false},
		{"未识别取值 weird", "weird", KindUnknown, false},
		{"空串", "", KindUnknown, false},
		{"unknown（显式）", "unknown", KindUnknown, false},
		{"大小写混写 Unknown", "Unknown", KindUnknown, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := domain.AffectedProduct{RangeKind: c.rangeKind, VersionStart: "1.0.0", VersionEnd: "2.0.0"}
			gotK, gotHit := Match("1.5.0", p)
			if gotK != c.wantK || gotHit != c.wantHit {
				t.Fatalf("Match(\"1.5.0\", {RangeKind:%q}) = (%q, %v)，期望 (%q, %v)",
					c.rangeKind, gotK, gotHit, c.wantK, c.wantHit)
			}
		})
	}
}

// TestMatch_CPEBoundaryFlags cpe 区间配 VersionEndInclusive / VersionStartExclusive
// 的边界语义：含端点时等于上界命中，独占时等于下界不命中。
func TestMatch_CPEBoundaryFlags(t *testing.T) {
	endInclusive := domain.AffectedProduct{
		RangeKind:           "cpe",
		VersionStart:        "1.2",
		VersionEnd:          "1.10",
		VersionEndInclusive: true,
	}
	startExclusive := domain.AffectedProduct{
		RangeKind:             "cpe",
		VersionStart:          "1.2",
		VersionEnd:            "1.10",
		VersionStartExclusive: true,
	}
	both := domain.AffectedProduct{
		RangeKind:             "cpe",
		VersionStart:          "1.2",
		VersionEnd:            "1.10",
		VersionEndInclusive:   true,
		VersionStartExclusive: true,
	}

	cases := []struct {
		name    string
		p       domain.AffectedProduct
		query   string
		wantK   Kind
		wantHit bool
	}{
		{"cpe 上界含：等于上界命中", endInclusive, "1.10", KindRange, true},
		{"cpe 上界含：超过上界不命中", endInclusive, "1.10.1", KindNone, false},
		{"cpe 上界含：区间内命中", endInclusive, "1.3", KindRange, true},
		{"cpe 下界独占：等于下界不命中", startExclusive, "1.2", KindNone, false},
		{"cpe 下界独占：高于下界命中", startExclusive, "1.3", KindRange, true},
		{"cpe 下界独占：低于下界不命中", startExclusive, "1.1", KindNone, false},
		{"cpe 上下界同时配置：等于上界命中", both, "1.10", KindRange, true},
		{"cpe 上下界同时配置：等于下界不命中", both, "1.2", KindNone, false},
		{"cpe 上下界同时配置：区间内命中", both, "1.5", KindRange, true},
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
