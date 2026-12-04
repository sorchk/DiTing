package domain

import "strings"

// 全局唯一 ID 家族的家族名常量。
//
// 这些家族的编号在整个生态里全局唯一：同一个编号在任何来源下都指向同一个漏洞。
const (
	FamilyCVE   = "CVE"
	FamilyCNNVD = "CNNVD"
	FamilyCNVD  = "CNVD"
	FamilyGHSA  = "GHSA"
	FamilyOSV   = "OSV"
	FamilyAVD   = "AVD"

	// 生态级 advisory 编号家族（Minor-3-1 补齐）。
	//
	// 这些编号同样是全局唯一的漏洞编号，此前不在家族表里，
	// 被误判成"源内局部编号"：回落规范 ID 时被加上源命名空间，
	// 于是同一个 advisory 在不同来源下漏合并（两行），
	// 且库内 primary_id 变成了非公开编号（"osv:GO-2021-0001"）。
	FamilyGO       = "GO"       // Go 官方漏洞库（vuln.go.dev）
	FamilyPYSEC    = "PYSEC"    // PyPI 安全公告
	FamilyRUSTSEC  = "RUSTSEC"  // RustSec
	FamilyRSEC     = "RSEC"     // RustSec 短编号形态
	FamilyMELT     = "MELT"     // OSV 生态的 MELT 编号
	FamilyDSA      = "DSA"      // Debian 安全公告
	FamilyALSA     = "ALSA"     // Alpine 安全公告
	FamilyUSN      = "USN"      // Ubuntu 安全公告
	FamilyELSA     = "ELSA"     // Oracle Linux 安全公告
	FamilyRHSA     = "RHSA"     // Red Hat 安全公告
	FamilySUSE     = "SUSE"     // SUSE 安全公告（SUSE-SU-*）
	FamilyOPENSUSE = "openSUSE" // openSUSE 安全公告
)

// idFamily 描述一个全局唯一编号家族：编号前缀与家族名。
type idFamily struct {
	prefix string
	family string
}

// globalIDFamilies 是"全局唯一漏洞编号"家族注册表。
//
// 收录标准：**只收录跨来源全局唯一的漏洞 advisory 编号前缀**。
// 不收录包名形态（npm:、pypi: 这类包坐标）—— 那是包坐标，不是漏洞编号，
// 收进来会让"同包不同版本"被误当成同一个漏洞。
//
// 扩展方式：往这张表里加一条 {prefix, family} 即可，
// 判定逻辑（"前缀匹配 + 编号体非空"两步）不需要改动。
//
// 顺序：长前缀在前（当前表内没有互为前缀的两项；这样排列是为了将来
// 新增更短的前缀时不会抢先命中，例如 "SUSE-SU-" 必须排在 "SUSE-" 之前）。
var globalIDFamilies = []idFamily{
	{prefix: "openSUSE-", family: FamilyOPENSUSE},
	{prefix: "RUSTSEC-", family: FamilyRUSTSEC},
	{prefix: "SUSE-SU-", family: FamilySUSE},
	{prefix: "CNNVD-", family: FamilyCNNVD},
	{prefix: "PYSEC-", family: FamilyPYSEC},
	{prefix: "CNVD-", family: FamilyCNVD},
	{prefix: "GHSA-", family: FamilyGHSA},
	{prefix: "MELT-", family: FamilyMELT},
	{prefix: "RSEC-", family: FamilyRSEC},
	{prefix: "ALSA-", family: FamilyALSA},
	{prefix: "ELSA-", family: FamilyELSA},
	{prefix: "RHSA-", family: FamilyRHSA},
	{prefix: "CVE-", family: FamilyCVE},
	{prefix: "OSV-", family: FamilyOSV},
	{prefix: "AVD-", family: FamilyAVD},
	{prefix: "DSA-", family: FamilyDSA},
	{prefix: "USN-", family: FamilyUSN},
	{prefix: "GO-", family: FamilyGO},
}

// GlobalIDFamilyPrefixes 返回已注册的全局唯一编号前缀（长前缀在前）。
//
// 用途：入库层从参考链接里解析公开编号时需要同一份前缀表
// （见 internal/etl 的 idInTextPattern）—— 家族表认得的前缀，
// 链接解析也必须认得，否则会出现"链接里解析不出编号、跨源链接无从谈起"的裂缝。
//
// 返回的是副本，调用方修改不影响注册表。
func GlobalIDFamilyPrefixes() []string {
	out := make([]string, 0, len(globalIDFamilies))
	for _, f := range globalIDFamilies {
		out = append(out, f.prefix)
	}
	return out
}

// GlobalIDFamily 返回规范 ID 所属的"全局唯一 ID 家族"。
//
// 返回值：
//   - 家族名（如 "CVE" / "CNNVD" / "CNVD" / "GHSA" / "OSV" / "AVD" / "GO" …）：
//     该 ID 属于对应家族，编号在所有来源之间全局唯一，
//     因此可以直接用作库内规范 ID（vulnerabilities.primary_id）；
//   - 空串：该 ID 不属于任何已知全局家族，是**源内局部编号**
//     （典型形态：纯数字 "12345"、"20240101-1"、来源自定义前缀等），
//     只在来源内部有意义，跨来源的同名编号**不得**当成同一个漏洞。
//
// 判定规则（两步，缺一不可）：
//  1. 前缀匹配**不区分大小写**（与 hasPrefixFold 风格一致），
//     但**不改动编号主体**：GHSA 等家族规范本身使用小写，
//     编号主体是大小写敏感的不透明标识；
//  2. 前缀之后必须有**非空编号体** —— 退化形态（"CVE-"、只带前缀没有编号）
//     不是有效的全局编号，按源内局部编号处理。
//     否则两个来源各一条 "CVE-" 会被当成同一个漏洞合并成一行（Minor-3-3）。
//
// 为什么需要这个函数：
// 入库层在记录自报 primary_id 为空时要回落 source_id，
// 但"能不能直接回落"取决于该编号是否全局唯一：
//   - 全局唯一家族的编号回落为 source_id 是**正确**的
//     （与其它来源的同名行合并正是想要的跨源合并）；
//   - 源内局部编号直接回落会把两个来源的同号记录并成同一条漏洞，
//     两个互不相干的漏洞被静默合并（标题、严重性、引用被混合），
//     后续向量化与检索会输出错误内容 —— 必须另加源命名空间。
//
// 放在 domain 层是为了让入库层（internal/etl）与后续各来源适配器共用同一套判定，
// 禁止各处各写一套前缀判断，否则口径迟早分叉。
//
// 命名空间形态的识别规则（供 M3 导出阶段派生 public_id 时使用）：
//
//	形态：形如 "<已知来源名>:<编号>"，分隔符是 ':'（例："osv:GO-2021-0001"）。
//	<已知来源名> 取自**受控来源集合**（见 ControlledSources：
//	cvelistv5 / nvd / cnnvd / cnvd / osv / avd，归一化后为小写）；
//	<编号> 是该来源下的编号，既可以是全局唯一家族编号
//	（"osv:GHSA-jfj8-2c5p-hpjv"），也可以是源内局部编号（"osv:12345"）。
//	判定：按第一个 ':' 切开，左半段去空白并小写后落在受控来源集合里、
//	右半段非空 → 认定为命名空间形态；否则认定为裸编号。
//
//	要点：命名空间形态**不能**直接当裸编号使用 —— 前缀只说明"编号属于哪个来源"，
//	去掉它就不再是同一个键（"osv:12345" 与 "12345" 不是同一个编号）。
//	反过来，裸编号（含全局家族编号）一律不带命名空间。
func GlobalIDFamily(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	for _, f := range globalIDFamilies {
		if !hasPrefixFold(id, f.prefix) {
			continue
		}
		// 家族判定要求前缀之后有非空编号体：
		// 退化形态（"CVE-"）不是有效的全局编号，按源内局部编号处理。
		if strings.TrimSpace(id[len(f.prefix):]) == "" {
			continue
		}
		return f.family
	}
	// 源内局部编号：没有全局唯一性保证。
	return ""
}
