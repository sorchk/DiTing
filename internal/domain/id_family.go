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
)

// GlobalIDFamily 返回规范 ID 所属的"全局唯一 ID 家族"。
//
// 返回值：
//   - "CVE" / "CNNVD" / "CNVD" / "GHSA" / "OSV" / "AVD"：
//     该 ID 属于对应家族，编号在所有来源之间全局唯一，
//     因此可以直接用作库内规范 ID（vulnerabilities.primary_id）；
//   - 空串：该 ID 不属于任何已知全局家族，是**源内局部编号**
//     （典型形态：纯数字 "12345"、"20240101-1"、来源自定义前缀等），
//     只在来源内部有意义，跨来源的同名编号**不得**当成同一个漏洞。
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
// 前缀比较大小写不敏感（先去掉首尾空白），但**不改动编号主体**：
// GHSA 等家族规范本身使用小写，编号主体是大小写敏感的不透明标识，
// 归一化只用于判定家族，不用于改写 ID。
func GlobalIDFamily(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	switch {
	case hasPrefixFold(id, "CVE-"):
		return FamilyCVE
	case hasPrefixFold(id, "CNNVD-"):
		return FamilyCNNVD
	case hasPrefixFold(id, "CNVD-"):
		return FamilyCNVD
	case hasPrefixFold(id, "GHSA-"):
		return FamilyGHSA
	case hasPrefixFold(id, "OSV-"):
		return FamilyOSV
	case hasPrefixFold(id, "AVD-"):
		return FamilyAVD
	default:
		// 源内局部编号：没有全局唯一性保证。
		return ""
	}
}
