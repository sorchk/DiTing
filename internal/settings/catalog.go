// 本文件是 system_settings 键位元数据的唯一来源（catalog）。
//
// 两套词表各司其职：
//   - Type 是界面词表（string / secret / int / duration / bool / json），
//     决定设置页渲染哪种控件、写入时如何校验；
//   - ValueType 是库列词表（string / number / bool / json），
//     受 system_settings.value_type 的 CHECK 约束限制。
//
// 两者由 valueTypeOf 固定映射：secret 与 duration 都以字符串入库，int 入库为数字。
//
// 键名常量、显示名、值类型、说明、分组、敏感标记、只读标记、排序与默认值
// 都在这里声明：设置页按 Catalog 渲染，EnsureCatalog 在服务启动时把同一份
// 元数据播种进库里。改键位只改这里一处。
//
// 与迁移脚本 internal/store/migrations/0007_single_user_settings.sql 里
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

// 界面词表：决定设置页渲染哪种控件。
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
	// TypeJSON 是 JSON 结构（例如凭据数组）。
	TypeJSON = "json"
)

// 库列词表：system_settings.value_type 的 CHECK 约束取值。
const (
	ValueTypeString = "string"
	ValueTypeNumber = "number"
	ValueTypeBool   = "bool"
	ValueTypeJSON   = "json"
)

// 分组名。
const (
	GroupAuth      = "auth"
	GroupEmbedding = "embedding"
	GroupRerank    = "rerank"
	GroupAI        = "ai"
	GroupETL       = "etl"
)

// Item 描述一个设置项：静态元数据 + （读列表时）当前值。
//
// 敏感项的 Value 被替换成空串，改用 Configured 与 Hint 表达「是否已配置」
// 以及末尾若干位提示，绝不回显明文。
type Item struct {
	// Key 是存储键（system_settings.key）。
	Key string
	// Label 是界面上的名称。
	Label string
	// Group 是分组名，界面按它分区。
	Group string
	// Type 是界面词表，取 Type* 常量之一。
	Type string
	// ValueType 是库列词表，取 ValueType* 常量之一。
	ValueType string
	// Description 是给管理员看的一句话说明。
	Description string
	// ReadOnly 为真时界面只读展示：值要么来自环境变量，
	// 要么只能通过专门的运维操作改（例如向量维度要重建索引，不能直接改）。
	ReadOnly bool
	// IsSecret 为真时值以 AES-GCM 密文存储，界面只回显末尾提示。
	IsSecret bool
	// SortOrder 是组内排序号。
	SortOrder int
	// DefaultValue 是默认值；nil 表示没有默认值。
	DefaultValue any

	// Value 是当前值（读列表时填充；敏感项恒为空串）。
	Value any
	// Configured 表示该项当前有值（值不是 JSON null）。
	Configured bool
	// Hint 是敏感值的末尾提示，非敏感项为空串。
	Hint string
	// UpdatedAt 是最后写入时间。
	UpdatedAt time.Time
}

// catalog 是设置页可见的可配置项。
//
// auth 组只放可以安全展示的三项（显示名、是否强制改密、是否启用 TOTP），
// 其余认证内部状态（密码哈希、用户句柄、TOTP 密钥、Passkey、恢复码、
// 初始化令牌）不进入设置页，避免把哈希与密文回显给界面。
// 顺序即界面展示顺序：先认证、再向量、再重排、再通用代理、最后抓取。
var catalog = []Item{
	{
		Key:          KeyAuthUsername,
		Label:        "系统显示名",
		Group:        GroupAuth,
		Type:         TypeString,
		ValueType:    ValueTypeString,
		Description:  "系统唯一用户的显示名，用于界面展示与审计记录。",
		ReadOnly:     true,
		SortOrder:    10,
		DefaultValue: "DiTing",
	},
	{
		Key:          KeyAuthMustChangePassword,
		Label:        "需要修改密码",
		Group:        GroupAuth,
		Type:         TypeBool,
		ValueType:    ValueTypeBool,
		Description:  "初始化后是否强制用户修改密码。",
		ReadOnly:     true,
		SortOrder:    20,
		DefaultValue: false,
	},
	{
		Key:          KeyAuthOTPEnabled,
		Label:        "启用 TOTP 二次认证",
		Group:        GroupAuth,
		Type:         TypeBool,
		ValueType:    ValueTypeBool,
		Description:  "是否启用 TOTP 二次认证，在个人中心扫码绑定。",
		ReadOnly:     true,
		SortOrder:    30,
		DefaultValue: false,
	},
	{
		Key:         KeyEmbeddingBaseURL,
		Label:       "向量服务地址",
		Group:       GroupEmbedding,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "OpenAI 兼容的向量服务根地址，例如 http://127.0.0.1:8001。留空即关闭语义检索。",
		SortOrder:   10,
	},
	{
		Key:         KeyEmbeddingAPIKey,
		Label:       "向量服务令牌",
		Group:       GroupEmbedding,
		Type:        TypeSecret,
		ValueType:   ValueTypeString,
		Description: "作为 Bearer 令牌发送，存库时加密。留空表示该服务不需要鉴权。",
		IsSecret:    true,
		SortOrder:   20,
	},
	{
		Key:         KeyEmbeddingModel,
		Label:       "向量模型",
		Group:       GroupEmbedding,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "例如 bge-m3。模型决定向量维度，换模型需要重建向量。",
		SortOrder:   30,
	},
	{
		Key:         KeyEmbeddingDim,
		Label:       "向量维度",
		Group:       GroupEmbedding,
		Type:        TypeInt,
		ValueType:   ValueTypeNumber,
		Description: "必须与向量服务实际输出的维度一致。改维度要走「换维度重建」，这里只读。",
		ReadOnly:    true,
		SortOrder:   40,
	},
	{
		Key:         KeyEmbeddingTimeout,
		Label:       "向量请求超时",
		Group:       GroupEmbedding,
		Type:        TypeDuration,
		ValueType:   ValueTypeString,
		Description: "单次向量请求的超时时间，例如 2s。超时按降级处理（降级为纯工程检索）。",
		SortOrder:   50,
	},
	{
		Key:         KeyRerankBaseURL,
		Label:       "重排服务地址",
		Group:       GroupRerank,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "OpenAI 兼容的重排服务根地址。留空表示不启用重排。",
		SortOrder:   10,
	},
	{
		Key:         KeyRerankAPIKey,
		Label:       "重排服务令牌",
		Group:       GroupRerank,
		Type:        TypeSecret,
		ValueType:   ValueTypeString,
		Description: "作为 Bearer 令牌发送，存库时加密。",
		IsSecret:    true,
		SortOrder:   20,
	},
	{
		Key:         KeyRerankModel,
		Label:       "重排模型",
		Group:       GroupRerank,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "例如 bge-reranker-v2-m3。",
		SortOrder:   30,
	},
	{
		Key:         KeyRerankTimeout,
		Label:       "重排请求超时",
		Group:       GroupRerank,
		Type:        TypeDuration,
		ValueType:   ValueTypeString,
		Description: "单次重排请求的超时时间，例如 3s。",
		SortOrder:   40,
	},
	{
		Key:         KeyAIProxy,
		Label:       "AI 服务代理",
		Group:       GroupAI,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "向量与重排服务走这个代理，支持 http/https/socks5/socks5h。留空表示直连。",
		SortOrder:   10,
	},
	{
		Key:         KeyETLSyncInterval,
		Label:       "抓取周期",
		Group:       GroupETL,
		Type:        TypeDuration,
		ValueType:   ValueTypeString,
		Description: "增量同步的间隔，例如 24h。调度器每轮都会重新读取这个值。",
		SortOrder:   10,
	},
	{
		Key:         KeyETLUserAgent,
		Label:       "抓取 User-Agent",
		Group:       GroupETL,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "抓取漏洞源时发送的 User-Agent。",
		SortOrder:   20,
	},
	{
		Key:         KeyETLProxy,
		Label:       "抓取代理",
		Group:       GroupETL,
		Type:        TypeString,
		ValueType:   ValueTypeString,
		Description: "抓取漏洞源走这个代理，支持 http/https/socks5/socks5h。留空表示直连。",
		SortOrder:   30,
	},
	{
		Key:          KeyETLAVDEnabled,
		Label:        "启用 AVD 来源",
		Group:        GroupETL,
		Type:         TypeBool,
		ValueType:    ValueTypeBool,
		Description:  "AVD 站点结构不稳定，默认关闭；开启后抓取失败会静默跳过，不影响其它来源。",
		SortOrder:    40,
		DefaultValue: false,
	},
	{
		Key:         KeyETLAVDCrawlInterval,
		Label:       "AVD 抓取周期",
		Group:       GroupETL,
		Type:        TypeDuration,
		ValueType:   ValueTypeString,
		Description: "AVD 来源的抓取间隔，例如 24h。",
		SortOrder:   50,
	},
}

// authCatalog 是认证组的完整元数据表（含不适合在设置页展示的内部项）。
//
// 它的作用有两个：
//   - EnsureCatalog 把这些键的元数据播种进库里；
//   - 服务内部按键读取时能拿到正确的敏感标记与默认值。
var authCatalog = map[string]Item{
	KeyAuthUsername: {
		Key: KeyAuthUsername, Label: "系统显示名", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "系统唯一用户的显示名，用于界面展示与审计记录。",
		ReadOnly:    true, SortOrder: 10, DefaultValue: "DiTing",
	},
	KeyAuthUserHandle: {
		Key: KeyAuthUserHandle, Label: "WebAuthn 用户句柄", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "WebAuthn 用户句柄（base64 编码的 16 字节），用于把 Passkey 断言映射回唯一身份。",
		ReadOnly:    true, SortOrder: 20,
	},
	KeyAuthPasswordHash: {
		Key: KeyAuthPasswordHash, Label: "密码哈希", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "Argon2id 密码哈希，仅由改密流程写入，界面永不显示。",
		ReadOnly:    true, SortOrder: 30,
	},
	KeyAuthPasswordUpdatedAt: {
		Key: KeyAuthPasswordUpdatedAt, Label: "密码最后修改时间", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "密码最后修改时间（RFC3339，UTC）。",
		ReadOnly:    true, SortOrder: 40,
	},
	KeyAuthMustChangePassword: {
		Key: KeyAuthMustChangePassword, Label: "需要修改密码", Group: GroupAuth,
		Type: TypeBool, ValueType: ValueTypeBool,
		Description: "初始化后是否强制用户修改密码。",
		ReadOnly:    true, SortOrder: 50, DefaultValue: false,
	},
	KeyAuthFailedLoginAttempts: {
		Key: KeyAuthFailedLoginAttempts, Label: "连续登录失败次数", Group: GroupAuth,
		Type: TypeInt, ValueType: ValueTypeNumber,
		Description: "连续登录失败次数，达到 5 次后锁定账号。",
		ReadOnly:    true, SortOrder: 60, DefaultValue: 0,
	},
	KeyAuthLockedUntil: {
		Key: KeyAuthLockedUntil, Label: "锁定截止时间", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "账号锁定截止时间（RFC3339，UTC），空表示未锁定。",
		ReadOnly:    true, SortOrder: 70,
	},
	KeyAuthLastLoginAt: {
		Key: KeyAuthLastLoginAt, Label: "最后登录时间", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "最后一次登录成功的时间（RFC3339，UTC）。",
		ReadOnly:    true, SortOrder: 80,
	},
	KeyAuthOTPEnabled: {
		Key: KeyAuthOTPEnabled, Label: "启用 TOTP 二次认证", Group: GroupAuth,
		Type: TypeBool, ValueType: ValueTypeBool,
		Description: "是否启用 TOTP 二次认证。",
		ReadOnly:    true, SortOrder: 90, DefaultValue: false,
	},
	KeyAuthOTPSecret: {
		Key: KeyAuthOTPSecret, Label: "TOTP 密钥", Group: GroupAuth,
		Type: TypeSecret, ValueType: ValueTypeString,
		Description: "TOTP 密钥，以 AES-GCM 密文存储，界面只回显末尾提示。",
		ReadOnly:    true, IsSecret: true, SortOrder: 100,
	},
	KeyAuthOTPConfirmedAt: {
		Key: KeyAuthOTPConfirmedAt, Label: "TOTP 确认时间", Group: GroupAuth,
		Type: TypeString, ValueType: ValueTypeString,
		Description: "TOTP 扫码确认时间（RFC3339，UTC）。",
		ReadOnly:    true, SortOrder: 110,
	},
	KeyAuthPasskeys: {
		Key: KeyAuthPasskeys, Label: "Passkey 凭据", Group: GroupAuth,
		Type: TypeJSON, ValueType: ValueTypeJSON,
		Description: "已注册的 Passkey 凭据列表（JSON 数组）。",
		ReadOnly:    true, SortOrder: 120, DefaultValue: []any{},
	},
	KeyAuthRecoveryCodes: {
		Key: KeyAuthRecoveryCodes, Label: "恢复码", Group: GroupAuth,
		Type: TypeJSON, ValueType: ValueTypeJSON,
		Description: "一次性恢复码的哈希列表（JSON 数组）。",
		ReadOnly:    true, SortOrder: 130, DefaultValue: []any{},
	},
	KeySetupToken: {
		Key: KeySetupToken, Label: "初始化令牌", Group: GroupAuth,
		Type: TypeSecret, ValueType: ValueTypeString,
		Description: "系统初始化令牌，以 AES-GCM 密文存储，供首次初始化使用。",
		ReadOnly:    true, IsSecret: true, SortOrder: 140,
	},
}

// Catalog 返回设置页可见的可配置项副本。
func Catalog() []Item {
	out := make([]Item, len(catalog))
	copy(out, catalog)
	return out
}

// allCatalogItems 返回全部键位元数据：设置页可见的目录，加上认证组
// 的内部项。EnsureCatalog 用它播种元数据。
func allCatalogItems() []Item {
	out := make([]Item, 0, len(catalog)+len(authCatalog))
	out = append(out, catalog...)
	for _, item := range authCatalog {
		out = append(out, item)
	}
	return out
}

// CatalogItem 按 key 取一项配置；不存在时返回 false。
//
// 认证组的内部项（密码哈希、用户句柄、TOTP 密钥、Passkey、恢复码、初始化令牌）
// 不在设置页可见的目录里，但内部仍可按 key 查到元数据。
func CatalogItem(key string) (Item, bool) {
	for _, item := range catalog {
		if item.Key == key {
			return item, true
		}
	}
	if item, ok := authCatalog[key]; ok {
		return item, true
	}
	return Item{}, false
}

// IsSecret 判断某个 key 是否是敏感项。
func IsSecret(key string) bool {
	item, ok := CatalogItem(key)
	return ok && item.IsSecret
}

// valueTypeOf 把界面词表映射成库列词表。
func valueTypeOf(uiType string) string {
	switch uiType {
	case TypeInt:
		return ValueTypeNumber
	case TypeBool:
		return ValueTypeBool
	case TypeJSON:
		return ValueTypeJSON
	default:
		return ValueTypeString
	}
}
