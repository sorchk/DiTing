package settings

// 设置项目录：系统设置页的字段清单。
//
// 这里是「哪些设置可以在界面上改」的唯一来源：后端只接受目录内的 key，
// 前端也按同一份目录渲染表单。新增可配置项时只改这里，
// 不用同时改前后端两套清单（两套清单迟早对不上）。

// 设置项的值类型。
const (
	// TypeString 是普通字符串。
	TypeString = "string"
	// TypeSecret 是敏感字符串（存库加密，界面只回显是否已配置）。
	TypeSecret = "secret"
	// TypeInt 是整数。
	TypeInt = "int"
	// TypeDuration 是时长（例如 "2s"、"24h"）。
	TypeDuration = "duration"
	// TypeBool 是布尔。
	TypeBool = "bool"
)

// Item 描述一个可配置项。
type Item struct {
	// Key 是存储键（system_settings.key）。
	Key string
	// Label 是界面上的名称。
	Label string
	// Group 是分组名，界面按它分区。
	Group string
	// Type 是值类型，取 Type* 常量之一。
	Type string
	// Description 是给管理员看的一句话说明。
	Description string
	// ReadOnly 为真时界面只读展示：值要么来自环境变量，
	// 要么只能通过专门的运维操作改（例如向量维度要重建索引，不能直接改）。
	ReadOnly bool
}

// 分组名。
const (
	GroupEmbedding = "embedding"
	GroupRerank    = "rerank"
	GroupAI        = "ai"
	GroupETL       = "etl"
)

// catalog 是全部可配置项。
//
// 顺序即界面展示顺序：先向量、再重排、再通用代理、最后抓取。
var catalog = []Item{
	{
		Key:         KeyEmbeddingBaseURL,
		Label:       "向量服务地址",
		Group:       GroupEmbedding,
		Type:        TypeString,
		Description: "OpenAI 兼容的向量服务根地址，例如 http://127.0.0.1:8001。留空即关闭语义检索。",
	},
	{
		Key:         KeyEmbeddingAPIKey,
		Label:       "向量服务令牌",
		Group:       GroupEmbedding,
		Type:        TypeSecret,
		Description: "作为 Bearer 令牌发送，存库时加密。留空表示该服务不需要鉴权。",
	},
	{
		Key:         KeyEmbeddingModel,
		Label:       "向量模型",
		Group:       GroupEmbedding,
		Type:        TypeString,
		Description: "例如 bge-m3。模型决定向量维度，换模型需要重建向量。",
	},
	{
		Key:         KeyEmbeddingDim,
		Label:       "向量维度",
		Group:       GroupEmbedding,
		Type:        TypeInt,
		Description: "必须与向量服务实际输出的维度一致。改维度要走「换维度重建」，这里只读。",
		ReadOnly:    true,
	},
	{
		Key:         KeyEmbeddingTimeout,
		Label:       "向量请求超时",
		Group:       GroupEmbedding,
		Type:        TypeDuration,
		Description: "单次向量请求的超时时间，例如 2s。超时按降级处理（降级为纯工程检索）。",
	},
	{
		Key:         KeyRerankBaseURL,
		Label:       "重排服务地址",
		Group:       GroupRerank,
		Type:        TypeString,
		Description: "OpenAI 兼容的重排服务根地址。留空表示不启用重排。",
	},
	{
		Key:         KeyRerankAPIKey,
		Label:       "重排服务令牌",
		Group:       GroupRerank,
		Type:        TypeSecret,
		Description: "作为 Bearer 令牌发送，存库时加密。",
	},
	{
		Key:         KeyRerankModel,
		Label:       "重排模型",
		Group:       GroupRerank,
		Type:        TypeString,
		Description: "例如 bge-reranker-v2-m3。",
	},
	{
		Key:         KeyRerankTimeout,
		Label:       "重排请求超时",
		Group:       GroupRerank,
		Type:        TypeDuration,
		Description: "单次重排请求的超时时间，例如 3s。",
	},
	{
		Key:         KeyAIProxy,
		Label:       "AI 服务代理",
		Group:       GroupAI,
		Type:        TypeString,
		Description: "向量与重排服务走这个代理，支持 http/https/socks5/socks5h。留空表示直连。",
	},
	{
		Key:         KeyETLSyncInterval,
		Label:       "抓取周期",
		Group:       GroupETL,
		Type:        TypeDuration,
		Description: "增量同步的间隔，例如 24h。调度器每轮都会重新读取这个值。",
	},
	{
		Key:         KeyETLUserAgent,
		Label:       "抓取 User-Agent",
		Group:       GroupETL,
		Type:        TypeString,
		Description: "抓取漏洞源时发送的 User-Agent。",
	},
	{
		Key:         KeyETLProxy,
		Label:       "抓取代理",
		Group:       GroupETL,
		Type:        TypeString,
		Description: "抓取漏洞源走这个代理，支持 http/https/socks5/socks5h。留空表示直连。",
	},
	{
		Key:         KeyETLAVDEnabled,
		Label:       "启用 AVD 来源",
		Group:       GroupETL,
		Type:        TypeBool,
		Description: "AVD 站点结构不稳定，默认关闭；开启后抓取失败会静默跳过，不影响其它来源。",
	},
	{
		Key:         KeyETLAVDCrawlInterval,
		Label:       "AVD 抓取周期",
		Group:       GroupETL,
		Type:        TypeDuration,
		Description: "AVD 来源的抓取间隔，例如 24h。",
	},
}

// Catalog 返回全部可配置项的副本。
func Catalog() []Item {
	out := make([]Item, len(catalog))
	copy(out, catalog)
	return out
}

// CatalogItem 按 key 取一项配置；不存在时返回 false。
func CatalogItem(key string) (Item, bool) {
	for _, item := range catalog {
		if item.Key == key {
			return item, true
		}
	}
	return Item{}, false
}

// IsSecret 判断某个 key 是否是敏感项。
func IsSecret(key string) bool {
	item, ok := CatalogItem(key)
	return ok && item.Type == TypeSecret
}
