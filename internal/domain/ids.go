package domain

import (
	"sort"
	"strings"
)

// 来源默认优先级权重，数值越大越权威（spec §6.4 字段冲突规则）。
const (
	priorityCvelistV5 = 50
	priorityNVD       = 40
	priorityCNNVD     = 30
	priorityOSV       = 20
	priorityAVD       = 10
)

// controlledSourcePriorities 受控来源集合及其默认优先级权重。
//
// 受控来源是入库层承认的来源标识（归一化后小写）：
// cvelistv5 / nvd / cnnvd / cnvd / osv / avd。
// 命名空间形态的规范 ID（"<来源>:<编号>"）里的来源名只允许取自这个集合，
// 详见 GlobalIDFamily 的注释（命名空间形态识别规则）。
var controlledSourcePriorities = map[string]int{
	"cvelistv5": priorityCvelistV5,
	"nvd":       priorityNVD,
	"cnnvd":     priorityCNNVD,
	"cnvd":      priorityCNNVD,
	"osv":       priorityOSV,
	"avd":       priorityAVD,
}

// ControlledSources 返回受控来源名集合（升序、去重）。
//
// 用途：
//   - 判定规范 ID 是否是命名空间形态（"<已知来源名>:<编号>"）；
//   - 入库层为参考链接里的公开编号派生命名空间形态候选，
//     用来命中库内以命名空间形态存放的历史行。
func ControlledSources() []string {
	out := make([]string, 0, len(controlledSourcePriorities))
	for s := range controlledSourcePriorities {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// DefaultSourcePriority 返回来源的默认优先级权重，数值越大越权威：
// cvelistv5(50) > nvd(40) > cnnvd(30) > osv(20) > avd(10)；未知来源为 0。
//
// 注意：函数名不叫 SourcePriority，以免与 SourceRecord.SourcePriority 字段同名混淆。
func DefaultSourcePriority(source string) int {
	return controlledSourcePriorities[strings.ToLower(strings.TrimSpace(source))]
}

// IsDomesticSource 判断是否为国内源（cnnvd / cnvd）。
func IsDomesticSource(source string) bool {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "cnnvd", "cnvd":
		return true
	default:
		return false
	}
}

// HasCVEID 判断标识是否以 CVE- 前缀开头（大小写不敏感）。
func HasCVEID(id string) bool {
	return hasPrefixFold(id, "CVE-")
}

// HasCNNVDID 判断标识是否以 CNNVD- 前缀开头（大小写不敏感）。
func HasCNNVDID(id string) bool {
	return hasPrefixFold(id, "CNNVD-")
}

// HasCNVDID 判断标识是否以 CNVD- 前缀开头（大小写不敏感）。
func HasCNVDID(id string) bool {
	return hasPrefixFold(id, "CNVD-")
}

// ChoosePrimaryID 按 C1 回退链挑选规范 ID：
//  1. CVE- 前缀优先；
//  2. 其次国内源编号 CNNVD- / CNVD-（CNNVD 优先于 CNVD，与出现顺序无关）；
//  3. 最后取其余候选中按出现顺序的第一个非空值。
//
// 候选中的空串与纯空白串会被忽略；返回值已去除首尾空白。
// 全部候选为空时返回空串（调用方必须显式跳过空 primary_id）。
//
// 大小写归一：只把 CVE- / CNNVD- / CNVD- 前缀转大写，其余部分保持原样
// （"cve-2024-0001" → "CVE-2024-0001"，"cve-2024-abc" → "CVE-2024-abc"）。
// 只归一前缀而非整串，是为了让编号主体保持来源原貌，
// 避免把并非编号的字符一并改写；真实 CVE 编号主体为数字，不受影响。
// 前缀归一后与数据库 primary_id 的大小写敏感 UNIQUE 约束口径一致，
// 同一漏洞因前缀大小写不同不会产生重复行。
// 其它来源的 ID（GHSA-…、OSV-…、AVD-… 等）保持原样，仅去除首尾空白。
func ChoosePrimaryID(candidates []string) string {
	var cnnvd, cnvd, other string
	for _, raw := range candidates {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		switch {
		case HasCVEID(c):
			// CVE 优先级最高，命中即返回。
			return upperKnownPrefix(c, "CVE-")
		case HasCNNVDID(c):
			if cnnvd == "" {
				cnnvd = upperKnownPrefix(c, "CNNVD-")
			}
		case HasCNVDID(c):
			if cnvd == "" {
				cnvd = upperKnownPrefix(c, "CNVD-")
			}
		default:
			if other == "" {
				other = c
			}
		}
	}
	if cnnvd != "" {
		return cnnvd
	}
	if cnvd != "" {
		return cnvd
	}
	return other
}

// upperKnownPrefix 只把 s 的已知前缀转大写，其余部分保持原样：
// "cve-2024-abc" → "CVE-2024-abc"；前缀不匹配时原样返回。
func upperKnownPrefix(s, prefix string) string {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return s
	}
	return strings.ToUpper(prefix) + s[len(prefix):]
}

// hasPrefixFold 判断 s 是否以 prefix 开头（大小写不敏感），比较前去除首尾空白。
func hasPrefixFold(s, prefix string) bool {
	s = strings.TrimSpace(s)
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}
