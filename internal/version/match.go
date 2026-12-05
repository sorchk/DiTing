// Package version 实现漏洞检索中的版本匹配语义（spec §6.5）。
//
// # 调用方必须按 Kind 分派，不能只看 matched 布尔值
//
//	KindExact   命中（精确版本相等）      → 保留该条结果
//	KindRange   命中（落在版本区间内）    → 保留该条结果
//	KindNone    明确不命中                → 应当过滤掉该条结果
//	KindUnknown 版本信息不足、无法判定    → 不得过滤（不过滤更安全：漏报 > 多报）
//
// 注意 KindNone 与 KindUnknown 的 matched 都是 false，语义却相反：前者"确定不受影响"，
// 后者"无法判定"。下游若只判断 matched == false 就一律保留，会把**明确不受影响**的版本
// 也留在结果里（Review Focus 第 2 条针对的是 KindUnknown，不是 KindNone）。
package version

import (
	"strconv"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/diting/diting/internal/domain"
)

// Kind 表示版本匹配的结果性质。
type Kind string

const (
	// KindExact 精确版本命中（p.VersionExact 与查询版本归一后相等）。
	KindExact Kind = "exact"
	// KindRange 版本区间命中。
	KindRange Kind = "range"
	// KindUnknown 版本信息不足，无法判定；调用方应不过滤。
	KindUnknown Kind = "unknown"
	// KindNone 明确不命中（例如精确版本不相等、或落在区间之外）；调用方应当过滤。
	KindNone Kind = "none"
)

// 区间比较语义（domain.AffectedProduct.RangeKind）。
const (
	rangeKindSemver  = "semver"
	rangeKindCPE     = "cpe"
	rangeKindUnknown = "unknown"
)

// Normalize 归一化版本串：去掉首尾空白，并去掉**一个**前导 "v" 或 "V"。
//
//	" v1.2.3 " → "1.2.3"
//	"vv1.2"    → "v1.2"（只剥一层）
func Normalize(v string) string {
	s := strings.TrimSpace(v)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = s[1:]
	}
	return s
}

// Parseable 判断版本串是否可解析（可用于版本判定）。
//
// 判定口径与 Match 内部完全一致：先 Normalize（去空白 + 剥一个前导 v），
// 再按"非空、无空白、无 *、无独立通配段（x/X/any）、首段为数字"检查。
//
// 暴露这个判断是为了让调用方在"查询版本本身就不可解析"时提前知道：
// 此时 Match 对任何受影响产品都会返回 KindUnknown（不过滤），
// 调用方据此可以跳过整套版本过滤流程。
func Parseable(v string) bool {
	return parseable(Normalize(v))
}

// Compare 按点分段比较两个版本串：段内能解析为整数则按数值比较，否则按字符串字典序比较；
// 段数不同时以 0 补齐缺失段后再比较。
//
//	Compare("1.10", "1.9")   == 1
//	Compare("1.2", "1.2.1")  == -1
//	Compare("1.2", "1.2.0")  == 0
//	Compare("1.0.a", "1.0.b") == -1（"a"、"b" 不是数值段 → 字典序）
func Compare(a, b string) int {
	as := strings.Split(Normalize(a), ".")
	bs := strings.Split(Normalize(b), ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		x := segmentAt(as, i)
		y := segmentAt(bs, i)
		xi, xok := parseSegment(x)
		yi, yok := parseSegment(y)
		if xok && yok {
			if xi != yi {
				if xi < yi {
					return -1
				}
				return 1
			}
			continue
		}
		// 至少一侧不是可比较的数值段（非数字，或数值超出 int64 范围）：
		// 退化为字典序比较。
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// segmentAt 取第 i 段，缺失时以 "0" 补齐（等价于按数值 0 参与比较）。
func segmentAt(segments []string, i int) string {
	if i < len(segments) {
		return segments[i]
	}
	return "0"
}

// parseSegment 解析数值段。
//
// 非纯数字、或数值超出 int64 范围（溢出）时返回 ok=false —— 此时该段按字典序比较。
// 风险提示：超长数字串（如 20 位以上的版本号）会因溢出而退化为字典序比较，
// 其顺序可能与数值序不同；这类版本号应避免进入本包。
func parseSegment(s string) (int64, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// Match 判定查询版本是否落在受影响产品 p 的版本范围内。
//
// 返回值（**必须按 Kind 分派**，不要只看 matched）：
//
//   - (KindExact, true)：精确版本命中，调用方保留该条结果。
//   - (KindRange, true)：落在版本区间内，调用方保留该条结果。
//   - (KindNone, false)：可以确定**不命中**（精确版本与查询版本不是同一版本，
//     或在区间之外），调用方**应当过滤掉**该条结果。
//   - (KindUnknown, false)：版本信息不足、无法判定（range_kind 非 semver/cpe、
//     查询版本为空或不可解析、精确版本不可解析、端点存在但不可解析），
//     调用方**不得过滤**该条结果。
//
// 判定顺序：查询版本可解析性 → 精确版本优先 → 区间语义（semver 或 cpe）。
//
// # version_exact 的比较口径
//
// 精确版本的比较与区间路径**保持一致**（spec §6.5），而不是字符串全等：
//
//   - 两端（查询版本、精确版本）都能规范化成 semver → 按 semver 比较，
//     预发布排在正式版之前（1.2.3-rc1 < 1.2.3）；
//   - 否则**整体退化**为点分段比较（数值段按数值、其余按字典序），
//     Compare()==0 即视为同一版本 —— 因此 "1.2" 与 "1.2.0" 视为同一版本，
//     不会因两端写法（段数）差异把**真正受影响的产品过滤掉**。
//
// "不可解析优先"原则不变：查询版本或精确版本不可解析时返回 KindUnknown（不过滤）。
func Match(query string, p domain.AffectedProduct) (Kind, bool) {
	q := Normalize(query)
	if !parseable(q) {
		// 查询版本为空或不可解析（"abc123"、"1.x"、"1.2 - 1.8" 等）：
		// 无法判定版本影响，不得据此过滤记录。
		return KindUnknown, false
	}

	// 精确版本优先：存在 version_exact 时不再走区间判定。
	if exact := Normalize(p.VersionExact); exact != "" {
		if !parseable(exact) {
			// 精确版本本身不可解析 → 无法判定（不过滤）。
			return KindUnknown, false
		}
		if sameVersion(q, exact) {
			return KindExact, true
		}
		return KindNone, false
	}

	// range_kind 取值域为 "semver" / "cpe" / "unknown"（DB CHECK 约束）。
	// 这里**按大小写敏感**识别：非规范取值（如 "SemVer"、"CPE"）视为未识别，
	// 与空串、其它未知取值一样按版本信息不足处理（不过滤），而不是猜测语义。
	kind := strings.TrimSpace(p.RangeKind)
	switch kind {
	case rangeKindSemver, rangeKindCPE:
		// 已知的区间语义，继续做区间判定。
	case rangeKindUnknown, "":
		// range_kind 显式为 unknown 或为空：版本信息不足，不做版本过滤。
		return KindUnknown, false
	default:
		// 未识别的 range_kind（含大小写不规范写法）：同样按版本信息不足处理（不做版本过滤）。
		return KindUnknown, false
	}

	start := Normalize(p.VersionStart)
	end := Normalize(p.VersionEnd)
	last := Normalize(p.LastAffected)

	// 端点"存在但不可解析"：该侧按无界处理，但**整条判定降级为 unknown**（不过滤），
	// 不能当作真的无界——否则可能造成假阳性命中。
	degraded := false
	if start != "" && !parseable(start) {
		start = ""
		degraded = true
	}
	if end != "" && !parseable(end) {
		end = ""
		degraded = true
	}
	if last != "" && !parseable(last) {
		last = ""
		degraded = true
	}
	if degraded {
		return KindUnknown, false
	}

	cmp := comparator(kind, q, start, end, last)

	if start != "" {
		c := cmp(q, start)
		if p.VersionStartExclusive {
			if c <= 0 {
				return KindNone, false
			}
		} else if c < 0 {
			return KindNone, false
		}
	}
	// 有效上界 = min(VersionEnd, LastAffected)（spec §6.5）：
	//   - VersionEnd 的含/不含由 VersionEndInclusive 决定；
	//   - LastAffected 视为 <= last（含端点）。
	// 两者同时存在时，要求同时满足两个约束，等价于取更严格的那个。
	if end != "" {
		c := cmp(q, end)
		if p.VersionEndInclusive {
			if c > 0 {
				return KindNone, false
			}
		} else if c >= 0 {
			return KindNone, false
		}
	}
	if last != "" {
		if cmp(q, last) > 0 {
			return KindNone, false
		}
	}
	return KindRange, true
}

// sameVersion 判定两个版本是否为同一版本。
//
// 比较口径与区间路径（comparator）一致：
//
//   - 两端都能规范化成 semver（semver.Canonical 非空）→ 按 semver 比较，
//     预发布排在正式版之前（1.2.3-rc1 < 1.2.3）；注意 x/mod/semver 把
//     "vMAJOR" / "vMAJOR.MINOR" 当作简写（Canonical("v1.2") == "v1.2.0"），
//     因此 "1.2" 与 "1.2.0" 在 semver 口径下本就相等；
//   - 否则**整体退化**为点分段比较：数值段按数值、其余按字典序，
//     Compare()==0 即视为同一版本（如 "1.2.3" 与 "1.2.3.0"）。
//
// 采用"整体退化"而非"逐端退化"：只要有一端不能规范化，两端就统一按点分段比较，
// 与区间路径的"整体退化"策略保持一致，避免同一对版本在不同写法下得出不同结论。
//
// 调用前提：a、b 均已归一（Normalize）且均可解析（parseable）。
func sameVersion(a, b string) bool {
	ca := semver.Canonical("v" + a)
	cb := semver.Canonical("v" + b)
	if ca != "" && cb != "" {
		return semver.Compare(ca, cb) == 0
	}
	return Compare(a, b) == 0
}

// comparator 返回该区间语义下使用的比较函数。
//
// semver：**整体退化**，不是逐端退化 —— 查询版本与区间内所有存在的端点
// （start / end / last_affected）只要有一个不能被 semver.Canonical 规范化，
// 整个区间比较就退回点分段比较。
//
// 哪些版本不能被 semver.Canonical 规范化？golang.org/x/mod/semver 把
// "vMAJOR" 与 "vMAJOR.MINOR" 当作 "vMAJOR.0.0" / "vMAJOR.MINOR.0" 的简写，
// 因此 "1"、"1.2" 之类**短版本是可规范化的**（Canonical("v1.2") == "v1.2.0"）；
// 真正不可规范化的是四段及以上（"1.2.3.4"）、非数字段（"1.2.3.RELEASE"）
// 以及带非法预发布/构建尾巴的写法。
//
// cpe：一律点分段比较，不套用 semver 的预发布规则。
func comparator(kind string, parts ...string) func(a, b string) int {
	if kind != rangeKindSemver {
		return Compare
	}
	for _, p := range parts {
		if p == "" {
			continue
		}
		if semver.Canonical("v"+p) == "" {
			// 端点中只要有一个不能规范化 → 整个区间退回点分段比较。
			return Compare
		}
	}
	return func(a, b string) int {
		ca := semver.Canonical("v" + a)
		cb := semver.Canonical("v" + b)
		if ca != "" && cb != "" {
			return semver.Compare(ca, cb)
		}
		return Compare(a, b)
	}
}

// parseable 判断归一化后的版本串是否可以作为"版本"参与比较。
//
// 规则（从严，Review Focus 第 2 条：宁可不过滤，也不要错误地过滤掉受影响产品）：
//
//   - 非空、且不含空白（"1.2 - 1.8" 这类多值写法视为不可解析）；
//   - 不含通配符 '*'，且不含独立的通配段 "x" / "X" / "any"；
//   - 首段必须是纯数字（"abc123"、"v-rc" 之类不可解析）；
//   - 规范 semver 的预发布标识（"1.2.3-rc1"）不影响可解析性：只看 '-' / '+' 之前的核心版本段。
func parseable(s string) bool {
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	if strings.Contains(s, "*") {
		return false
	}
	core := s
	if i := strings.IndexAny(core, "-+"); i >= 0 {
		core = core[:i]
	}
	for i, seg := range strings.Split(core, ".") {
		if seg == "" {
			return false
		}
		if isWildcard(seg) {
			return false
		}
		if i == 0 && !isDigits(seg) {
			return false
		}
	}
	return true
}

// isWildcard 判断一个版本段是否是通配符（"x" / "X" / "any" / "*"）。
func isWildcard(seg string) bool {
	switch strings.ToLower(seg) {
	case "x", "any", "*":
		return true
	}
	return false
}

// isDigits 判断字符串是否是纯数字（非空）。
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
