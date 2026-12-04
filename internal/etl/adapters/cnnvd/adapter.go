package cnnvd

import (
	"context"

	"github.com/diting/diting/internal/etl"
)

// Adapter 是 CNNVD 的 etl.Adapter 实现（桩）。
//
// 为什么是桩：官方数据接口要求前端签名（POST /cnnvdweb/tourist/sign +
// X-Appid / X-Timestamp），XML 包下载入口同样在签名 + 权限体系内，
// 项目决定不做逆向抓取（详见 docs/etl/cnnvd.md）。
// 因此本适配器不实现任何抓取逻辑，Fetch 一律返回 etl.ErrNotSupported，
// 以便在适配器清单里保留 CNNVD 这个来源、同时默认关闭其自动同步。
//
// 手工导入通道见 etl.ImportXML 与 `diting import cnnvd <file|dir>`。
type Adapter struct{}

// New 返回一个 CNNVD 适配器桩。
func New() *Adapter { return &Adapter{} }

// Name 返回来源标识。
func (a *Adapter) Name() string { return Source }

// Fetch 不支持自动抓取：CNNVD 走管理员手工导入官方 XML 包。
func (a *Adapter) Fetch(ctx context.Context, cur etl.Cursor) (etl.Batch, error) {
	return etl.Batch{}, etl.ErrNotSupported
}
