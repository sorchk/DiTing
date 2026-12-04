// Package version 实现漏洞检索中的版本匹配语义（spec §6.5）。
//
// 核心概念：
//   - Kind 描述一次匹配的性质：exact（精确命中）、range（区间命中）、
//     unknown（版本信息不足，无法判定）、none（明确不命中）。
//   - Match 返回的第二个值 matched 只有在"确定命中"时为 true；
//     matched=false 时调用方不得据此把记录过滤掉（Review Focus 第 2 条）。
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
	// KindNone 明确不命中（例如精确版本不相等、或落在区间之外）。
	KindNone Kind = "none"
)

// 区间比较语义（domain.AffectedProduct.RangeKind）。
const (
	rangeKindSemver = "semver"
	rangeKindCPE    = "cpe"
	rangeKindUnknwn = "unknown"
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

// Compare 按点分段比较两个版本串：段内能解析为整数则按数值比较，否则按字符串字典序比较；
// 段数不同时以 0 补齐缺失段后再比较。
//
//	Compare("1.10", "1.9")   == 1
//	Compare("1.2", "1.2.1")  == -1
//	Compare("1.2", "1.2.0")  == 0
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
		xi, xerr := strconv.Atoi(x)
		yi, yerr := strconv.Atoi(y)
		if xerr == nil && yerr == nil {
			if xi != yi {
				if xi < yi {
					return -1
				}
				return 1
			}
			continue
		}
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

// Match 判定查询版本是否落在受影响产品 p 的版本范围内。
//
// 返回值：
//   - (KindExact, true)：精确版本命中。
//   - (KindRange, true)：落在版本区间内。
//   - (KindNone, false)：可以确定**不命中**（精确版本不等，或在区间之外）。
//   - (KindUnknown, false)：版本信息不足、无法判定（range_kind 为 unknown、
//     查询版本为空、或查询版本无法解析为任何可比版本）；此时调用方应**不过滤**。
//
// 判定顺序：查询版本合法性 → 精确版本优先 → 区间语义（semver 或 cpe）。
func Match(query string, p domain.AffectedProduct) (Kind, bool) {
	q := Normalize(query)
	if q == "" || !comparable(q) {
		// 查询版本为空或根本不是一个版本（无任何数字），无法判定。
		return KindUnknown, false
	}

	// 精确版本优先：存在 version_exact 时不再走区间判定。
	if exact := Normalize(p.VersionExact); exact != "" {
		if q == exact {
			return KindExact, true
		}
		return KindNone, false
	}

	kind := strings.ToLower(strings.TrimSpace(p.RangeKind))
	switch kind {
	case rangeKindSemver, rangeKindCPE:
	case rangeKindUnknwn, "":
		// range_kind 未知（含空值）：版本信息不足，不做版本过滤。
		return KindUnknown, false
	default:
		return KindUnknown, false
	}

	start := Normalize(p.VersionStart)
	end := Normalize(p.VersionEnd)
	// 端点为空或不是可比版本串时视为该侧无界。
	if !comparable(start) {
		start = ""
	}
	if !comparable(end) {
		end = ""
	}

	cmp := comparator(kind)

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
	return KindRange, true
}

// comparator 返回该区间语义下使用的比较函数。
//
// semver：两端都能被 semver.Canonical 规范化时用 semver 语义（预发布版本排在正式版之前），
// 否则退化为点分段比较（例如 "1.2"、"1.2.3.4" 这类非规范 semver）。
// cpe：一律点分段比较，不套用 semver 的预发布规则。
func comparator(kind string) func(a, b string) int {
	if kind != rangeKindSemver {
		return Compare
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

// comparable 判断一个字符串是否可以作为"版本"参与比较：非空且至少包含一个数字。
func comparable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}
