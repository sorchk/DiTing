package settings

import (
	"sort"
	"strings"
	"time"
)

// 设置项目录：system_settings 键位元数据的**唯一来源**。
//
// 单用户模式后，系统状态（认证信息 + 各类设置项）统一存放在 system_settings 这张
// KV 表里。这份目录描述每个键的展示名、值类型、分组、是否敏感、是否只读、
// 排序与默认值：
//
//   - 后端启动时调用 Service.EnsureCatalog 把元数据同步进库；
//   - 设置接口按目录渲染字段、按目录校验提交上来的 key；
//   - 前端也按同一份目录渲染表单。
//
// 新增可配置项时只改这里，不用同时改前后端两套清单（两套清单迟早对不上）。

// 设置项 key。认证相关的键承载单用户模式下的全部登录状态。
const (
	// KeyAuthUsername 是系统显示名。
	KeyAuthUsername = "auth.username"
	// KeyAuthUserHandle 是 WebAuthn 用户句柄（16 字节随机数的 base64）。
	KeyAuthUserHandle = "auth.user_handle"
	// KeyAuthPasswordHash 是 Argon2id 密码哈希。
	KeyAuthPasswordHash = "auth.password_hash"
	// KeyAuthPasswordUpdatedAt 是密码最后修改时间（RFC3339）。
	KeyAuthPasswordUpdatedAt = "auth.password_updated_at"
	// KeyAuthMustChangePassword 表示下次登录后必须改密。
	KeyAuthMustChangePassword = "auth.must_change_password"
	// KeyAuthFailedLoginAttempts 是连续登录失败次数。
	KeyAuthFailedLoginAttempts = "auth.failed_login_attempts"
	// KeyAuthLockedUntil 是账号锁定截止时间（RFC3339，空串表示未锁定）。
	KeyAuthLockedUntil = "auth.locked_until"
	// KeyAuthLastLoginAt 是最后成功登录时间（RFC3339）。
	KeyAuthLastLoginAt = "auth.last_login_at"
	// KeyAuthOTPEnabled 表示是否启用 TOTP 二次认证。
	KeyAuthOTPEnabled = "auth.otp_enabled"
	// KeyAuthOTPSecret 是 TOTP 共享密钥（敏感，存库加密）。
	KeyAuthOTPSecret = "auth.otp_secret"
	// KeyAuthOTPConfirmedAt 是 TOTP 密钥确认时间（RFC3339）。
	KeyAuthOTPConfirmedAt = "auth.otp_confirmed_at"
	// KeyAuthPasskeys 是已注册的 Passkey 凭据列表（JSON 数组）。
	KeyAuthPasskeys = "auth.passkeys"
	// KeyAuthRecoveryCodes 是一次性恢复码的哈希列表（JSON 数组）。
	KeyAuthRecoveryCodes = "auth.recovery_codes"
	// KeySetupToken 是初始化令牌（bootstrap token）的存储键。
	//
	// 设计文档 §7:518：SETUP_TOKEN 显式配置时优先用环境变量；
	// 未配置时可用 `diting setup-token --generate` 生成并存到这张表。
	KeySetupToken = "auth.setup_token"

	// 向量（Embedding）相关键。
	KeyEmbeddingBaseURL = "embedding.base_url"
	KeyEmbeddingAPIKey  = "embedding.api_key"
	KeyEmbeddingModel   = "embedding.model"
	KeyEmbeddingDim     = "embedding.dim"
	KeyEmbeddingTimeout = "embedding.timeout"

	// 重排（Rerank）相关键。
	KeyRerankBaseURL = "rerank.base_url"
	KeyRerankAPIKey  = "rerank.api_key"
	KeyRerankModel   = "rerank.model"
	KeyRerankTimeout = "rerank.timeout"

	// KeyAIProxy 是向量与重排共用的代理。
	KeyAIProxy = "ai.proxy"

	// 抓取（ETL）相关键。
	KeyETLSyncInterval     = "etl.sync_interval"
	KeyETLUserAgent        = "etl.user_agent"
	KeyETLProxy            = "etl.proxy"
	KeyETLAVDEnabled       = "etl.avd_enabled"
	KeyETLAVDCrawlInterval = "etl.avd_crawl_interval"
)

// 设置项的值类型（写入 system_settings.value_type 列的取值集合）。
const (
	// TypeString 是字符串。
	TypeString = "string"
	// TypeNumber 是数字。
	TypeNumber = "number"
	// TypeBool 是布尔。
	TypeBool = "bool"
	// TypeJSON 是任意 JSON 结构（对象或数组）。
	TypeJSON = "json"
)

// 旧版值类型标签（兼容别名）。
//
// 旧目录用 string/secret/int/duration/bool 描述「界面怎么渲染这个字段」，
// 新目录用 string/number/bool/json 描述「库里存的是什么 JSON 类型」，
// 敏感与否改由 IsSecret 单独表达。这组常量保留给还在用旧标签的调用方
// （例如 internal/api 的设置页），内部通过 legacyType 做映射。
const (
	// TypeSecret 是旧标签：敏感字符串（存库加密，界面只回显是否已配置）。
	TypeSecret = "secret"
	// TypeInt 是旧标签：整数。
	TypeInt = "int"
	// TypeDuration 是旧标签：时长字符串（例如 "2s"、"24h"）。
	TypeDuration = "duration"
)

// 分组名。
const (
	// GroupAuth 是认证与账号状态分组。
	GroupAuth = "auth"
	// GroupEmbedding 是向量服务分组。
	GroupEmbedding = "embedding"
	// GroupRerank 是重排服务分组。
	GroupRerank = "rerank"
	// GroupAI 是通用 AI 请求分组。
	GroupAI = "ai"
	// GroupETL 是抓取分组。
	GroupETL = "etl"
	// GroupSystem 是不属于任何业务分组的兜底分组。
	GroupSystem = "system"
)

// Meta 是一个键位的元数据。
type Meta struct {
	// Name 是界面上的展示名。
	Name string
	// ValueType 是值的 JSON 类型，取 TypeString/TypeNumber/TypeBool/TypeJSON 之一。
	ValueType string
	// Description 是给管理员看的一句话说明。
	Description string
	// Group 是分组名，界面按它分区。
	Group string
	// IsSecret 为真时值加密入库，界面只回显是否已配置与末尾提示。
	IsSecret bool
	// IsReadonly 为真时界面只读展示：值只能通过专门的运维操作改。
	IsReadonly bool
	// SortOrder 是同组内的展示顺序。
	SortOrder int
	// DefaultValue 是默认值（未设置时的回落值），nil 表示没有默认值。
	DefaultValue any
}

// Item 是一个设置项（含值与元数据）。
type Item struct {
	// Key 是存储键（system_settings.key）。
	Key string
	// Name 是界面上的展示名。
	Name string
	// Value 是当前值；敏感项一律为空字符串。
	Value any
	// ValueType 是值的 JSON 类型。
	ValueType string
	// DefaultValue 是默认值。
	DefaultValue any
	// Description 是给管理员看的一句话说明。
	Description string
	// Group 是分组名。
	Group string
	// IsSecret 表示该值加密存储。
	IsSecret bool
	// IsReadonly 表示该值只读。
	IsReadonly bool
	// SortOrder 是同组内的展示顺序。
	SortOrder int
	// UpdatedAt 是最后更新时间。
	UpdatedAt time.Time
	// Configured 表示该项是否有值（值不是 JSON null）。
	Configured bool
	// Hint 是敏感值的末尾提示，不足以还原明文。
	Hint string

	// 以下三个字段是给还在用旧目录接口的调用方（例如 internal/api 的设置页）
	// 留的兼容字段，分别等价于 Name、legacyType(ValueType, IsSecret)、IsReadonly。
	Label    string
	Type     string
	ReadOnly bool
}

// Catalog 是全部键位的元数据，键位元数据的唯一来源。
var Catalog = map[string]Meta{
	// —— 认证与账号状态（单用户模式）——
	KeyAuthUsername: {
		Name:         "系统显示名",
		ValueType:    TypeString,
		Description:  "系统对外显示的名称，登录后界面标题与审计日志都用它。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    10,
		DefaultValue: "DiTing",
	},
	KeyAuthUserHandle: {
		Name:        "WebAuthn 用户句柄",
		ValueType:   TypeString,
		Description: "Passkey 校验时使用的用户句柄，初始化后不应更改。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   20,
	},
	KeyAuthPasswordHash: {
		Name:        "密码哈希",
		ValueType:   TypeString,
		Description: "Argon2id 密码哈希，只由改密与重置流程写入。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   30,
	},
	KeyAuthPasswordUpdatedAt: {
		Name:        "密码最后修改时间",
		ValueType:   TypeString,
		Description: "密码最后一次修改的时间（RFC3339），用于判断是否需要改密。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   40,
	},
	KeyAuthMustChangePassword: {
		Name:         "需要修改密码",
		ValueType:    TypeBool,
		Description:  "为真时要求用户下次登录后立即修改密码。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    50,
		DefaultValue: false,
	},
	KeyAuthFailedLoginAttempts: {
		Name:         "连续登录失败次数",
		ValueType:    TypeNumber,
		Description:  "连续登录失败次数，累计到 5 次锁定账号 15 分钟。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    60,
		DefaultValue: 0,
	},
	KeyAuthLockedUntil: {
		Name:        "锁定截止时间",
		ValueType:   TypeString,
		Description: "账号锁定截止时间（RFC3339），空字符串表示未锁定。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   70,
	},
	KeyAuthLastLoginAt: {
		Name:        "最后登录时间",
		ValueType:   TypeString,
		Description: "最后一次成功登录的时间（RFC3339）。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   80,
	},
	KeyAuthOTPEnabled: {
		Name:         "启用 TOTP 二次认证",
		ValueType:    TypeBool,
		Description:  "为真时登录除密码外还需要输入 TOTP 动态口令。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    90,
		DefaultValue: false,
	},
	KeyAuthOTPSecret: {
		Name:        "TOTP 密钥",
		ValueType:   TypeString,
		Description: "TOTP 动态口令的共享密钥，存库加密，界面只回显末尾提示。",
		Group:       GroupAuth,
		IsReadonly:  true,
		IsSecret:    true,
		SortOrder:   100,
	},
	KeyAuthOTPConfirmedAt: {
		Name:        "TOTP 确认时间",
		ValueType:   TypeString,
		Description: "TOTP 密钥的确认时间（RFC3339），用于判断二次认证是否已启用。",
		Group:       GroupAuth,
		IsReadonly:  true,
		SortOrder:   110,
	},
	KeyAuthPasskeys: {
		Name:         "Passkey 凭据",
		ValueType:    TypeJSON,
		Description:  "已注册的 Passkey 凭据列表（JSON 数组）。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    120,
		DefaultValue: []any{},
	},
	KeyAuthRecoveryCodes: {
		Name:         "恢复码",
		ValueType:    TypeJSON,
		Description:  "一次性恢复码的哈希列表（JSON 数组）。",
		Group:        GroupAuth,
		IsReadonly:   true,
		SortOrder:    130,
		DefaultValue: []any{},
	},
	KeySetupToken: {
		Name:        "初始化令牌",
		ValueType:   TypeString,
		Description: "首次初始化系统用的引导令牌，存库加密，可用命令行重新生成。",
		Group:       GroupAuth,
		IsReadonly:  true,
		IsSecret:    true,
		SortOrder:   140,
	},

	// —— 向量服务 ——
	KeyEmbeddingBaseURL: {
		Name:        "Embedding 服务地址",
		ValueType:   TypeString,
		Description: "OpenAI 兼容的向量服务根地址，例如 http://127.0.0.1:8001；留空表示关闭语义检索。",
		Group:       GroupEmbedding,
		SortOrder:   10,
	},
	KeyEmbeddingAPIKey: {
		Name:        "Embedding API Key",
		ValueType:   TypeString,
		Description: "向量服务的 Bearer 令牌，存库加密；留空表示该服务不需要鉴权。",
		Group:       GroupEmbedding,
		IsSecret:    true,
		SortOrder:   20,
	},
	KeyEmbeddingModel: {
		Name:        "Embedding 模型名",
		ValueType:   TypeString,
		Description: "向量模型名，例如 bge-m3；换模型需要重建向量索引。",
		Group:       GroupEmbedding,
		SortOrder:   30,
	},
	KeyEmbeddingDim: {
		Name:        "向量维度",
		ValueType:   TypeNumber,
		Description: "必须与向量服务实际输出的维度一致，改维度需要重建向量索引。",
		Group:       GroupEmbedding,
		SortOrder:   40,
	},
	KeyEmbeddingTimeout: {
		Name:        "Embedding 超时（秒）",
		ValueType:   TypeNumber,
		Description: "单次向量请求的超时时间（秒），超时按降级处理。",
		Group:       GroupEmbedding,
		SortOrder:   50,
	},

	// —— 重排服务 ——
	KeyRerankBaseURL: {
		Name:        "Rerank 服务地址",
		ValueType:   TypeString,
		Description: "OpenAI 兼容的重排服务根地址；留空表示不启用重排。",
		Group:       GroupRerank,
		SortOrder:   10,
	},
	KeyRerankAPIKey: {
		Name:        "Rerank API Key",
		ValueType:   TypeString,
		Description: "重排服务的 Bearer 令牌，存库加密。",
		Group:       GroupRerank,
		IsSecret:    true,
		SortOrder:   20,
	},
	KeyRerankModel: {
		Name:        "Rerank 模型名",
		ValueType:   TypeString,
		Description: "重排模型名，例如 bge-reranker-v2-m3。",
		Group:       GroupRerank,
		SortOrder:   30,
	},
	KeyRerankTimeout: {
		Name:        "Rerank 超时（秒）",
		ValueType:   TypeNumber,
		Description: "单次重排请求的超时时间（秒）。",
		Group:       GroupRerank,
		SortOrder:   40,
	},

	// —— 通用 AI 请求 ——
	KeyAIProxy: {
		Name:        "AI 请求代理",
		ValueType:   TypeString,
		Description: "向量与重排服务共用的代理，支持 http/https/socks5/socks5h；留空表示直连。",
		Group:       GroupAI,
		SortOrder:   10,
	},

	// —— 抓取 ——
	KeyETLSyncInterval: {
		Name:        "同步周期（秒）",
		ValueType:   TypeNumber,
		Description: "增量同步的间隔（秒），调度器每轮都会重新读取该值。",
		Group:       GroupETL,
		SortOrder:   10,
	},
	KeyETLUserAgent: {
		Name:        "抓取 User-Agent",
		ValueType:   TypeString,
		Description: "抓取漏洞源时发送的 User-Agent。",
		Group:       GroupETL,
		SortOrder:   20,
	},
	KeyETLProxy: {
		Name:        "抓取代理",
		ValueType:   TypeString,
		Description: "抓取漏洞源使用的代理，支持 http/https/socks5/socks5h；留空表示直连。",
		Group:       GroupETL,
		SortOrder:   30,
	},
	KeyETLAVDEnabled: {
		Name:         "启用 AVD 源",
		ValueType:    TypeBool,
		Description:  "为真时抓取 AVD 来源；该来源结构不稳定，抓取失败会被静默跳过。",
		Group:        GroupETL,
		SortOrder:    40,
		DefaultValue: false,
	},
	KeyETLAVDCrawlInterval: {
		Name:        "AVD 抓取周期（秒）",
		ValueType:   TypeNumber,
		Description: "AVD 来源的抓取间隔（秒）。",
		Group:       GroupETL,
		SortOrder:   50,
	},
}

// CatalogItem 按 key 取一项设置（含元数据）；不存在时返回 false。
func CatalogItem(key string) (Item, bool) {
	meta, ok := Catalog[key]
	if !ok {
		return Item{}, false
	}
	return itemFromMeta(key, meta), true
}

// CatalogItems 返回全部可配置项（按分组与排序），供旧版设置页渲染表单。
//
// 与 Catalog 的区别：这里**不含认证分组**——认证状态由专门的流程
// （初始化、改密、二次认证）维护，不在通用设置表单里编辑。
func CatalogItems() []Item {
	keys := make([]string, 0, len(Catalog))
	for key, meta := range Catalog {
		if meta.Group == GroupAuth {
			continue
		}
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := Catalog[keys[i]], Catalog[keys[j]]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		if a.SortOrder != b.SortOrder {
			return a.SortOrder < b.SortOrder
		}
		return keys[i] < keys[j]
	})

	items := make([]Item, 0, len(keys))
	for _, key := range keys {
		items = append(items, itemFromMeta(key, Catalog[key]))
	}
	return items
}

// IsSecret 判断某个 key 是否是敏感项。
func IsSecret(key string) bool {
	meta, ok := Catalog[key]
	return ok && meta.IsSecret
}

// itemFromMeta 由元数据构造一个不含值的设置项。
func itemFromMeta(key string, meta Meta) Item {
	item := Item{
		Key:          key,
		Name:         meta.Name,
		ValueType:    meta.ValueType,
		DefaultValue: meta.DefaultValue,
		Description:  meta.Description,
		Group:        meta.Group,
		IsSecret:     meta.IsSecret,
		IsReadonly:   meta.IsReadonly,
		SortOrder:    meta.SortOrder,
	}
	item.Label = meta.Name
	item.Type = legacyType(meta.ValueType, meta.IsSecret)
	item.ReadOnly = meta.IsReadonly
	return item
}

// legacyType 把新的值类型映射回旧标签，供旧调用方判断界面渲染方式。
//
// 旧目录里「时长」是一个独立类型（duration），新目录统一按秒用数字表示，
// 因此这里没有 duration 对应物：数字映射成 int。
func legacyType(valueType string, secret bool) string {
	if secret {
		return TypeSecret
	}
	switch valueType {
	case TypeNumber:
		return TypeInt
	case TypeBool:
		return TypeBool
	case TypeJSON:
		return TypeString
	default:
		return TypeString
	}
}

// inferValueType 按值的 JSON 类型推断 value_type。
func inferValueType(val any) string {
	switch val.(type) {
	case nil:
		return TypeString
	case string:
		return TypeString
	case bool:
		return TypeBool
	case float32, float64, int, int32, int64, uint, uint32, uint64:
		return TypeNumber
	default:
		return TypeJSON
	}
}

// groupOfKey 按 key 的前缀段推断分组，例如 "embedding.api_key" → "embedding"。
func groupOfKey(key string) string {
	if i := strings.Index(key, "."); i > 0 {
		return key[:i]
	}
	return GroupSystem
}
