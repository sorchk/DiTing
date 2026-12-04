package domain

import "strings"

// NormalizePrimaryID 归一化规范 ID（vulnerabilities.primary_id）。
//
// 归一口径（全项目唯一）：
//   - 去掉首尾空白；
//   - 只把 CVE- / CNNVD- / CNVD- 三个前缀大写，其余部分保持原样
//     （"cve-2024-9001" → "CVE-2024-9001"，"cve-2024-abc" → "CVE-2024-abc"）；
//   - 其它前缀（GHSA- / OSV- / AVD- 等）整体保持原样：
//     它们是大小写敏感的不透明标识（GHSA 规范本身使用小写），
//     对其做大写归一会把两个不同的标识折叠成同一个规范 ID。
//
// 为什么需要单独一个函数：
// 入库层（internal/etl）必须在**查**（唯一键查询）与**写**（落库）两侧使用
// 完全相同的归一口径。只写不查时，小写候选命中不了库里已存在的大写主键，
// 会走 INSERT 并在写入时被归一成大写，直接撞上
// vulnerabilities_primary_id_key 唯一约束，导致整条记录（含事务内全部写入）回滚丢失。
//
// 与 domain.ChoosePrimaryID 的关系：
// ChoosePrimaryID 负责"选哪个"（C1 回退链），本函数负责"归一成什么"。
// 控制器将在合并阶段把 ChoosePrimaryID 改为复用本函数，
// 本文件不得与 internal/domain/ids.go 的既有实现分叉。
func NormalizePrimaryID(id string) string {
	id = strings.TrimSpace(id)
	if id == "" {
		return ""
	}
	switch {
	case HasCVEID(id):
		return "CVE-" + id[len("CVE-"):]
	case HasCNNVDID(id):
		return "CNNVD-" + id[len("CNNVD-"):]
	case HasCNVDID(id):
		return "CNVD-" + id[len("CNVD-"):]
	default:
		return id
	}
}
