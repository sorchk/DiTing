package etl

import (
	"context"
	"errors"
	"time"

	"github.com/diting/diting/internal/domain"
)

// ErrNotSupported 表示该来源不支持自动抓取。
//
// 用于"保留适配器接口、但默认关闭自动同步"的来源：
// 例如 CNNVD 只支持管理员手工导入官方 XML 包（见 docs/etl/cnnvd.md），
// 其适配器桩的 Fetch 一律返回本错误。
var ErrNotSupported = errors.New("该来源不支持自动抓取")

// Cursor 是增量同步游标。
//
// 适配器把它当作不透明状态使用：管线负责持久化（sync_state.cursor，JSONB），
// 下次抓取时再原样取回。ETag / LastModified / Token 覆盖常见的增量语义，
// Extra 用于承载适配器私有的额外游标字段。
type Cursor struct {
	// ETag 是上次响应的 ETag，适配器可用它做条件请求。
	ETag string `json:"etag,omitempty"`
	// LastModified 是上次响应的 Last-Modified 时间。
	LastModified time.Time `json:"last_modified,omitempty"`
	// Token 是分页游标或增量水位令牌。
	Token string `json:"token,omitempty"`
	// Extra 承载适配器私有的附加游标字段。
	Extra map[string]string `json:"extra,omitempty"`
}

// IsZero 判断游标是否为空（首次同步）。
func (c Cursor) IsZero() bool {
	return c.ETag == "" && c.LastModified.IsZero() && c.Token == "" && len(c.Extra) == 0
}

// Batch 是一次抓取的结果。
//
// Records 为本次抓到的原始来源记录（尚未归一化入库），
// Next 是本次抓取之后的新游标。
type Batch struct {
	// Records 是本次抓取到的来源记录。
	Records []domain.SourceRecord `json:"records"`
	// Next 是下一轮同步使用的游标。
	Next Cursor `json:"next"`
}

// Adapter 是漏洞来源适配器接口。
//
// 每个公开漏洞源（CVE、NVD、CNNVD、CNVD、OSV、AVD 等）实现一个 Adapter，
// 管线负责调度、幂等入库与生命周期管理，适配器只负责"怎么取数据"。
type Adapter interface {
	// Name 返回来源标识，同时也是 sync_state / sync_runs 的分区键。
	Name() string
	// Fetch 按给定游标抓取一批记录。
	Fetch(ctx context.Context, cur Cursor) (Batch, error)
}

// Result 是一次同步的结果统计。
type Result struct {
	// Fetched 是本次抓取到的记录数。
	Fetched int `json:"fetched"`
	// Upserted 是成功入库（幂等写入）的记录数。
	Upserted int `json:"upserted"`
	// Failed 是入库失败的记录数（失败不会阻塞其余记录）。
	Failed int `json:"failed"`
}
