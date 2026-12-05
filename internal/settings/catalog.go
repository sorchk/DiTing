// 本文件是 system_settings 键位元数据的唯一来源（catalog）。
//
// 键名常量、显示名、值类型、说明、分组、敏感标记、只读标记、排序与默认值
// 都在这里声明：设置页按 Catalog 渲染，EnsureCatalog 在服务启动时把同一份
// 元数据播种进库里。改键位只改这里一处。
//
// 与迁移脚本 internal/store/migrations/0006_single_user_settings.sql 里
// 搬迁 auth.* 时写下的元数据必须保持一致（键名、类型、敏感标记、排序）。
package settings

import "time"

// 键名常量。命名规则是「分组.小写点分」，键名即 API 参数名。
const (
	// auth 组：单用户认证状态。整组只读，由登录/改密/MFA 接口维护。
	KeyAuthUsername            = "auth.username"
	KeyAuthUserHandle          = "auth.user_handle"
	KeyAuthPasswordHash        = "auth.password_hash"
	KeyAuthPasswordUpdatedAt   = "auth.password_updated_at"
	KeyAuthMustChangePassword  = "auth.must_change_password"
	KeyAuthFailedLoginAttempts = "auth.failed_login_attempts"
	KeyAuthLockedUntil         = "auth.locked_until"
	KeyAuthLastLoginAt         = "auth.last_login_at"
	KeyAuthOTPEnabled          = "auth.otp_enabled"
	KeyAuthOTPSecret           = "auth.otp_secret"
	KeyAuthOTPConfirmedAt      = "auth.otp_confirmed_at"
	KeyAuthPasskeys            = "auth.passkeys"
	KeyAuthRecoveryCodes       = "auth.recovery_codes"

	// KeySetupToken 是初始化令牌（bootstrap token）的存储键。
	//
	// 设计文档 §7:518：SETUP_TOKEN 显式配置时优先用环境变量；
	// 未配置时可用 `diting setup-token --generate` 生成并存到这张表。
	KeySetupToken = "auth.setup_token"

	// embedding 组：向量化服务。
	KeyEmbeddingBaseURL = "embedding.base_url"
	KeyEmbeddingAPIKey  = "embedding.api_key"
	KeyEmbeddingModel   = "embedding.model"
	KeyEmbeddingDim     = "embedding.dim"
	KeyEmbeddingTimeout = "embedding.timeout"

	// rerank 组：重排服务。
	KeyRerankBaseURL = "rerank.base_url"
	KeyRerankAPIKey  = "rerank.api_key"
	KeyRerankModel   = "rerank.model"
	KeyRerankTimeout = "rerank.timeout"

	// ai 组：AI 增强请求。
	KeyAIProxy = "ai.proxy"

	// etl 组：外部数据抓取。
	KeyETLSyncInterval     = "etl.sync_interval"
	KeyETLUserAgent        = "etl.user_agent"
	KeyETLProxy            = "etl.proxy"
	KeyETLAVDEnabled       = "etl.avd_enabled"
	KeyETLAVDCrawlInterval = "etl.avd_crawl_interval"
)

// 值类型。取值受 system_settings.value_type 的 CHECK 约束限制。
const (
	ValueTypeString = "string"
	ValueTypeNumber = "number"
	ValueTypeBool   = "bool"
	ValueTypeJSON   = "json"
)

// Meta 是一个键位的静态元数据。
//
// 元数据与「当前值」无关：值存在 system_settings.value 里，元数据在这里声明，
// 启动时由 EnsureCatalog 写进库里。
type Meta struct {
	// Name 是界面展示的标题。
	Name string
	// ValueType 决定界面渲染哪种控件：string / number / bool / json。
	ValueType string
	// Description 是面向用户的一句话说明。
	Description string
	// Group 是界面分区。
	Group string
	// IsSecret 为真时值以 AES-GCM 密文存储，界面只回显末尾提示。
	IsSecret bool
	// IsReadonly 为真时不允许在设置界面修改（auth.* 整组只读）。
	IsReadonly bool
	// SortOrder 是组内排序号。
	SortOrder int
	// DefaultValue 是默认值；nil 表示没有默认值。
	DefaultValue any
}

// Item 是一行设置项：元数据 + 当前值。
//
// 敏感项的 Value 被替换成空串，改用 Configured 与 Hint 表达「是否已配置」
// 以及末尾若干位提示，绝不回显明文。
type Item struct {
	Key          string
	Name         string
	Value        any
	ValueType    string
	DefaultValue any
	Description  string
	Group        string
	IsSecret     bool
	IsReadonly   bool
	SortOrder    int
	UpdatedAt    time.Time
	// Configured 表示该项当前有值（值不是 JSON null）。
	Configured bool
	// Hint 是敏感值的末尾提示，非敏感项为空串。
	Hint string
}

// Catalog 是全部键位的元数据表，键名是唯一索引。
//
// 与设计文档 §5.2 的键位清单一一对应。
var Catalog = map[string]Meta{
	KeyAuthUsername: {
		Name: "系统显示名", ValueType: ValueTypeString,
		Description: "系统唯一用户的显示名，用于界面展示与审计记录。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 10,
		DefaultValue: "DiTing",
	},
	KeyAuthUserHandle: {
		Name: "WebAuthn 用户句柄", ValueType: ValueTypeString,
		Description: "WebAuthn 用户句柄（base64 编码的 16 字节），用于把 Passkey 断言映射回唯一身份。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 20,
	},
	KeyAuthPasswordHash: {
		Name: "密码哈希", ValueType: ValueTypeString,
		Description: "Argon2id 密码哈希，仅由改密流程写入，界面永不显示。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 30,
	},
	KeyAuthPasswordUpdatedAt: {
		Name: "密码最后修改时间", ValueType: ValueTypeString,
		Description: "密码最后修改时间（RFC3339，UTC）。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 40,
	},
	KeyAuthMustChangePassword: {
		Name: "需要修改密码", ValueType: ValueTypeBool,
		Description: "初始化后是否强制用户修改密码。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 50,
		DefaultValue: false,
	},
	KeyAuthFailedLoginAttempts: {
		Name: "连续登录失败次数", ValueType: ValueTypeNumber,
		Description: "连续登录失败次数，达到 5 次后锁定账号。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 60,
		DefaultValue: 0,
	},
	KeyAuthLockedUntil: {
		Name: "锁定截止时间", ValueType: ValueTypeString,
		Description: "账号锁定截止时间（RFC3339，UTC），空表示未锁定。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 70,
	},
	KeyAuthLastLoginAt: {
		Name: "最后登录时间", ValueType: ValueTypeString,
		Description: "最后一次登录成功的时间（RFC3339，UTC）。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 80,
	},
	KeyAuthOTPEnabled: {
		Name: "启用 TOTP 二次认证", ValueType: ValueTypeBool,
		Description: "是否启用 TOTP 二次认证。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 90,
		DefaultValue: false,
	},
	KeyAuthOTPSecret: {
		Name: "TOTP 密钥", ValueType: ValueTypeString,
		Description: "TOTP 密钥，以 AES-GCM 密文存储，界面只回显末尾提示。",
		Group:       "auth", IsSecret: true, IsReadonly: true, SortOrder: 100,
	},
	KeyAuthOTPConfirmedAt: {
		Name: "TOTP 确认时间", ValueType: ValueTypeString,
		Description: "TOTP 扫码确认时间（RFC3339，UTC）。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 110,
	},
	KeyAuthPasskeys: {
		Name: "Passkey 凭据", ValueType: ValueTypeJSON,
		Description: "已注册的 Passkey 凭据列表（JSON 数组）。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 120,
		DefaultValue: []any{},
	},
	KeyAuthRecoveryCodes: {
		Name: "恢复码", ValueType: ValueTypeJSON,
		Description: "一次性恢复码的哈希列表（JSON 数组）。",
		Group:       "auth", IsSecret: false, IsReadonly: true, SortOrder: 130,
		DefaultValue: []any{},
	},
	KeySetupToken: {
		Name: "初始化令牌", ValueType: ValueTypeString,
		Description: "系统初始化令牌，以 AES-GCM 密文存储，供首次初始化使用。",
		Group:       "auth", IsSecret: true, IsReadonly: true, SortOrder: 140,
	},

	KeyEmbeddingBaseURL: {
		Name: "Embedding 服务地址", ValueType: ValueTypeString,
		Description: "Embedding 服务地址，留空则使用内置默认值。",
		Group:       "embedding", IsSecret: false, IsReadonly: false, SortOrder: 10,
	},
	KeyEmbeddingAPIKey: {
		Name: "Embedding API Key", ValueType: ValueTypeString,
		Description: "Embedding 服务 API Key，以 AES-GCM 密文存储。",
		Group:       "embedding", IsSecret: true, IsReadonly: false, SortOrder: 20,
	},
	KeyEmbeddingModel: {
		Name: "Embedding 模型名", ValueType: ValueTypeString,
		Description: "Embedding 模型名。",
		Group:       "embedding", IsSecret: false, IsReadonly: false, SortOrder: 30,
	},
	KeyEmbeddingDim: {
		Name: "向量维度", ValueType: ValueTypeNumber,
		Description: "向量维度，决定向量库建表时的列宽。",
		Group:       "embedding", IsSecret: false, IsReadonly: false, SortOrder: 40,
	},
	KeyEmbeddingTimeout: {
		Name: "Embedding 超时（秒）", ValueType: ValueTypeNumber,
		Description: "Embedding 请求超时时间（秒）。",
		Group:       "embedding", IsSecret: false, IsReadonly: false, SortOrder: 50,
	},
	KeyRerankBaseURL: {
		Name: "Rerank 服务地址", ValueType: ValueTypeString,
		Description: "Rerank 服务地址，留空则使用内置默认值。",
		Group:       "rerank", IsSecret: false, IsReadonly: false, SortOrder: 10,
	},
	KeyRerankAPIKey: {
		Name: "Rerank API Key", ValueType: ValueTypeString,
		Description: "Rerank 服务 API Key，以 AES-GCM 密文存储。",
		Group:       "rerank", IsSecret: true, IsReadonly: false, SortOrder: 20,
	},
	KeyRerankModel: {
		Name: "Rerank 模型名", ValueType: ValueTypeString,
		Description: "Rerank 模型名。",
		Group:       "rerank", IsSecret: false, IsReadonly: false, SortOrder: 30,
	},
	KeyRerankTimeout: {
		Name: "Rerank 超时（秒）", ValueType: ValueTypeNumber,
		Description: "Rerank 请求超时时间（秒）。",
		Group:       "rerank", IsSecret: false, IsReadonly: false, SortOrder: 40,
	},
	KeyAIProxy: {
		Name: "AI 请求代理", ValueType: ValueTypeString,
		Description: "AI 增强请求使用的代理地址。",
		Group:       "ai", IsSecret: false, IsReadonly: false, SortOrder: 10,
	},
	KeyETLSyncInterval: {
		Name: "同步周期（秒）", ValueType: ValueTypeNumber,
		Description: "定时同步周期（秒）。",
		Group:       "etl", IsSecret: false, IsReadonly: false, SortOrder: 10,
	},
	KeyETLUserAgent: {
		Name: "抓取 User-Agent", ValueType: ValueTypeString,
		Description: "抓取外部数据时使用的 User-Agent。",
		Group:       "etl", IsSecret: false, IsReadonly: false, SortOrder: 20,
	},
	KeyETLProxy: {
		Name: "抓取代理", ValueType: ValueTypeString,
		Description: "抓取外部数据时使用的代理地址。",
		Group:       "etl", IsSecret: false, IsReadonly: false, SortOrder: 30,
	},
	KeyETLAVDEnabled: {
		Name: "启用 AVD 源", ValueType: ValueTypeBool,
		Description: "是否启用 AVD（攻击面漏洞）数据源。",
		Group:       "etl", IsSecret: false, IsReadonly: false, SortOrder: 40,
		DefaultValue: false,
	},
	KeyETLAVDCrawlInterval: {
		Name: "AVD 抓取周期（秒）", ValueType: ValueTypeNumber,
		Description: "AVD 数据源的抓取周期（秒）。",
		Group:       "etl", IsSecret: false, IsReadonly: false, SortOrder: 50,
	},
}
