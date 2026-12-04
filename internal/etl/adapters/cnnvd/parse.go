// Package cnnvd 是 CNNVD 手工导入通道的适配器包。
//
// CNNVD 不做自动抓取（官方数据接口需要前端签名，见 docs/etl/cnnvd.md 的实测结论），
// 因此本包只提供两件事：
//   - ParseXML：解析管理员手工获取的官方 XML 包；
//   - Adapter：满足 etl.Adapter 接口的桩，Fetch 一律返回 etl.ErrNotSupported，
//     用于在适配器清单里保留 CNNVD 这个来源、但默认关闭其自动同步。
//
// 解析实现放在子包 cnnvdrec：internal/etl 的 ImportXML 需要调用解析器，
// 若本包 import internal/etl（为了 Adapter 桩）而 internal/etl 又 import 本包，
// 会构成循环依赖；拆成子包后依赖方向是 cnnvd → etl → cnnvdrec → domain。
package cnnvd

import (
	"io"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl/adapters/cnnvd/cnnvdrec"
)

// Source 是 CNNVD 来源标识。
const Source = cnnvdrec.Source

// ParseXML 流式解析 CNNVD 官方 XML 包，返回归一化后的来源记录列表。
//
// 整包 XML 非法时返回错误；单条记录缺编号时跳过该条（不影响其它记录），
// 需要知道跳过条数时用 ParseXMLWithStats。
func ParseXML(r io.Reader) ([]domain.SourceRecord, error) {
	return cnnvdrec.ParseXML(r)
}

// ParseXMLWithStats 在 ParseXML 的基础上额外返回"因缺编号被跳过"的条目数。
func ParseXMLWithStats(r io.Reader) ([]domain.SourceRecord, int, error) {
	return cnnvdrec.ParseXMLWithStats(r)
}
