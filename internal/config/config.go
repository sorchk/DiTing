// Package config 负责谛听服务的配置加载与启动校验。
//
// 配置项与设计文档 §13 的配置清单一一对应，只从环境变量读取；
// 系统设置页对这些项的覆盖属于后续任务，不在本包范围内。
//
// Load 与 LoadFromEnv 在校验失败时返回 nil 与错误，调用方必须先判断 err。
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// 配置项默认值（设计文档 §13）。留空即表示“未配置”的可选项直接用空串，不设默认值常量。
const (
	defaultBindAddr         = "127.0.0.1:9191"
	defaultPublicOrigin     = "http://localhost:9191"
	defaultLogLevel         = "info"
	defaultSessionTTL       = 168 * time.Hour
	defaultWebAuthnRPID     = "localhost"
	defaultWebAuthnRPName   = "谛听"
	defaultEmbeddingDim     = 1024
	defaultEmbeddingTimeout = 2 * time.Second
	defaultRerankTimeout    = 3 * time.Second
	defaultETLSyncInterval  = 24 * time.Hour
	defaultETLHTTPTimeout   = 60 * time.Second
	defaultETLUserAgent     = "diting/1.0 (+local)"
	defaultETLCrawlInterval = 24 * time.Hour

	// 自动向量回填（服务进程内常驻消费 embedding_jobs 待办队列）的默认值。
	//
	// 默认开启：ETL 同步入库后新漏洞会排进待办队列，
	// 没人消费它们就一直没有向量，语义检索长期降级。
	defaultEmbeddingAutoBackfill       = true
	defaultEmbeddingBackfillWorkers    = 4
	defaultEmbeddingBackfillBatch      = 32
	defaultEmbeddingBackfillMaxAttempt = 3
	defaultEmbeddingBackfillBackoff    = 10 * time.Second
	defaultEmbeddingBackfillIdle       = 5 * time.Second
)

// Config 是服务的完整配置。
type Config struct {
	// 服务
	BindAddr            string
	PublicOrigin        string
	LogLevel            string
	SessionCookieSecure bool
	SessionTTL          time.Duration

	// WebAuthn
	WebAuthnRPID     string
	WebAuthnRPOrigin string
	WebAuthnRPName   string

	// 数据库与认证
	DatabaseURL      string
	OTPEncryptionKey []byte
	SetupToken       string

	// MCP
	MCPAllowedOrigins []string

	// AI 增强
	EmbeddingBaseURL string
	EmbeddingAPIKey  string
	EmbeddingModel   string
	EmbeddingDim     int
	EmbeddingTimeout time.Duration
	RerankBaseURL    string
	RerankAPIKey     string
	RerankModel      string
	RerankTimeout    time.Duration
	AIProxy          string

	// 自动向量回填：服务启动后常驻消费 embedding_jobs 待办队列。
	EmbeddingAutoBackfill         bool
	EmbeddingBackfillWorkers      int
	EmbeddingBackfillBatch        int
	EmbeddingBackfillMaxAttempts  int
	EmbeddingBackfillBackoff      time.Duration
	EmbeddingBackfillIdleInterval time.Duration

	// ETL
	ETLSources       []string
	ETLOsvEcosystems []string
	ETLSyncInterval  time.Duration
	ETLNVDAPIKey     string
	// ETLHTTPTimeout 是 ETL 抓取的**空闲读超时**：连续这么久没有收到
	// 任何响应数据才判定为卡死。慢速但持续有数据的下载不会被打断
	// （整体超时另有 30 分钟上限兜底）。
	ETLHTTPTimeout      time.Duration
	ETLUserAgent        string
	ETLProxy            string
	ETLAVDEnabled       bool
	ETLAVDCrawlInterval time.Duration
}

// Load 从进程环境变量加载配置。
func Load() (*Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv 通过给定的取值函数加载配置并完成校验。
//
// 校验通过时返回填好默认值与解析值的 *Config；校验失败时返回 nil 与错误，
// 调用方必须在 err != nil 时终止，不要在忽略 err 的情况下继续使用配置。
// 错误信息中总是包含出问题的环境变量名。
func LoadFromEnv(getenv func(string) string) (*Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}

	var errs []error
	c := &Config{}

	// 服务
	c.BindAddr = envString(getenv, "BIND_ADDR", defaultBindAddr)
	c.PublicOrigin = envString(getenv, "PUBLIC_ORIGIN", defaultPublicOrigin)
	c.LogLevel = envString(getenv, "LOG_LEVEL", defaultLogLevel)
	c.SessionCookieSecure = envBool(getenv, "SESSION_COOKIE_SECURE", false, &errs)
	c.SessionTTL = envDuration(getenv, "SESSION_TTL", defaultSessionTTL, &errs)

	// WebAuthn：RP origin 默认跟随 PUBLIC_ORIGIN
	c.WebAuthnRPID = envString(getenv, "WEBAUTHN_RP_ID", defaultWebAuthnRPID)
	c.WebAuthnRPOrigin = envString(getenv, "WEBAUTHN_RP_ORIGIN", c.PublicOrigin)
	c.WebAuthnRPName = envString(getenv, "WEBAUTHN_RP_NAME", defaultWebAuthnRPName)

	// 数据库与认证
	c.DatabaseURL = strings.TrimSpace(getenv("DATABASE_URL"))
	c.SetupToken = strings.TrimSpace(getenv("SETUP_TOKEN"))
	key, err := parseOTPEncryptionKey(getenv("OTP_ENCRYPTION_KEY"))
	if err != nil {
		errs = append(errs, err)
	}
	c.OTPEncryptionKey = key

	// MCP：默认只允许 PUBLIC_ORIGIN
	c.MCPAllowedOrigins = envList(getenv, "MCP_ALLOWED_ORIGINS", []string{c.PublicOrigin})

	// AI 增强
	c.EmbeddingBaseURL = envString(getenv, "EMBEDDING_BASE_URL", "")
	c.EmbeddingAPIKey = strings.TrimSpace(getenv("EMBEDDING_API_KEY"))
	c.EmbeddingModel = envString(getenv, "EMBEDDING_MODEL", "")
	c.EmbeddingDim = envInt(getenv, "EMBEDDING_DIM", defaultEmbeddingDim, &errs)
	c.EmbeddingTimeout = envDuration(getenv, "EMBEDDING_TIMEOUT", defaultEmbeddingTimeout, &errs)
	c.RerankBaseURL = envString(getenv, "RERANK_BASE_URL", "")
	c.RerankAPIKey = strings.TrimSpace(getenv("RERANK_API_KEY"))
	c.RerankModel = envString(getenv, "RERANK_MODEL", "")
	c.RerankTimeout = envDuration(getenv, "RERANK_TIMEOUT", defaultRerankTimeout, &errs)
	c.AIProxy = envString(getenv, "AI_PROXY", "")

	// 自动向量回填
	c.EmbeddingAutoBackfill = envBool(getenv, "EMBEDDING_AUTO_BACKFILL", defaultEmbeddingAutoBackfill, &errs)
	c.EmbeddingBackfillWorkers = envInt(getenv, "EMBEDDING_BACKFILL_WORKERS", defaultEmbeddingBackfillWorkers, &errs)
	c.EmbeddingBackfillBatch = envInt(getenv, "EMBEDDING_BACKFILL_BATCH", defaultEmbeddingBackfillBatch, &errs)
	c.EmbeddingBackfillMaxAttempts = envInt(getenv, "EMBEDDING_BACKFILL_MAX_ATTEMPTS", defaultEmbeddingBackfillMaxAttempt, &errs)
	c.EmbeddingBackfillBackoff = envDuration(getenv, "EMBEDDING_BACKFILL_BACKOFF", defaultEmbeddingBackfillBackoff, &errs)
	c.EmbeddingBackfillIdleInterval = envDuration(getenv, "EMBEDDING_BACKFILL_IDLE_INTERVAL", defaultEmbeddingBackfillIdle, &errs)
	// 回填参数为 0 或负数没有意义（取不到任务、或一失败就判死），
	// 按「未设置」处理回落到默认值，而不是让服务起不来。
	if c.EmbeddingBackfillWorkers < 1 {
		c.EmbeddingBackfillWorkers = defaultEmbeddingBackfillWorkers
	}
	if c.EmbeddingBackfillBatch < 1 {
		c.EmbeddingBackfillBatch = defaultEmbeddingBackfillBatch
	}
	if c.EmbeddingBackfillMaxAttempts < 1 {
		c.EmbeddingBackfillMaxAttempts = defaultEmbeddingBackfillMaxAttempt
	}
	if c.EmbeddingBackfillIdleInterval <= 0 {
		c.EmbeddingBackfillIdleInterval = defaultEmbeddingBackfillIdle
	}

	// ETL
	// 默认三源自动同步；CNNVD 不做逆向抓取，改由管理员手工导入官方 XML 包（D21）。
	c.ETLSources = envList(getenv, "ETL_SOURCES", []string{"cvelistv5", "nvd", "osv"})
	c.ETLOsvEcosystems = envList(getenv, "ETL_OSV_ECOSYSTEMS", []string{"npm", "pypi", "go", "maven", "debian", "alpine"})
	c.ETLSyncInterval = envDuration(getenv, "ETL_SYNC_INTERVAL", defaultETLSyncInterval, &errs)
	c.ETLNVDAPIKey = strings.TrimSpace(getenv("ETL_NVD_API_KEY"))
	c.ETLHTTPTimeout = envDuration(getenv, "ETL_HTTP_TIMEOUT", defaultETLHTTPTimeout, &errs)
	c.ETLUserAgent = envString(getenv, "ETL_USER_AGENT", defaultETLUserAgent)
	c.ETLProxy = envString(getenv, "ETL_PROXY", "")
	c.ETLAVDEnabled = envBool(getenv, "ETL_AVD_ENABLED", false, &errs)
	c.ETLAVDCrawlInterval = envDuration(getenv, "ETL_AVD_CRAWL_INTERVAL", defaultETLCrawlInterval, &errs)

	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		// 校验失败一律返回 nil，避免调用方在忽略 err 时拿到半成品配置。
		return nil, err
	}
	return c, nil
}

// DatabaseURL 只解析数据库连接串，不做其他配置校验。
//
// 迁移命令只需要数据库连接串，不应被 OTP 密钥等与数据库无关的校验项挡住，
// 因此单独提供这个轻量入口。返回的连接串已去掉首尾空白；
// 未设置或只有空白时返回错误，错误信息包含环境变量名 DATABASE_URL。
func DatabaseURL(getenv func(string) string) (string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	dsn := strings.TrimSpace(getenv("DATABASE_URL"))
	if dsn == "" {
		return "", errors.New("DATABASE_URL 未设置")
	}
	return dsn, nil
}

// OTPEncryptionKey 解析 OTP 加密密钥，返回 32 字节密钥。
//
// 单独暴露给只需要密钥的子命令（如 diting setup-token 需要加密系统设置项）。
// 返回值不包含密钥内容，错误信息里也不会泄漏密钥。
func OTPEncryptionKey(getenv func(string) string) ([]byte, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	return parseOTPEncryptionKey(getenv("OTP_ENCRYPTION_KEY"))
}

// Validate 校验配置，返回全部问题的合并错误；错误信息中包含出问题的环境变量名。
//
// 对同一个变量只报一次错：OTP 密钥的长度问题在解析阶段（parseOTPEncryptionKey）已经报过，
// 因此这里只在密钥已解析出来但长度仍不对时才补充长度错误。
func (c *Config) Validate() error {
	var errs []error

	if strings.TrimSpace(c.DatabaseURL) == "" {
		errs = append(errs, errors.New("DATABASE_URL 未设置"))
	}
	if c.OTPEncryptionKey != nil && len(c.OTPEncryptionKey) != 32 {
		errs = append(errs, fmt.Errorf("OTP_ENCRYPTION_KEY 长度非法：期望 32 字节（64 位 hex 或 32 字节明文），实际 %d 字节", len(c.OTPEncryptionKey)))
	}
	if strings.TrimSpace(c.BindAddr) == "" {
		errs = append(errs, errors.New("BIND_ADDR 未设置"))
	}
	if err := validateHTTPURL(c.PublicOrigin); err != nil {
		errs = append(errs, fmt.Errorf("PUBLIC_ORIGIN 非法：%w", err))
	}
	if err := validateHTTPURL(c.WebAuthnRPOrigin); err != nil {
		errs = append(errs, fmt.Errorf("WEBAUTHN_RP_ORIGIN 非法：%w", err))
	}
	// Passkey 只能在浏览器地址栏所对应的 origin 下使用，因此两者必须一致（忽略尾斜杠差异）。
	if c.PublicOrigin != "" && c.WebAuthnRPOrigin != "" &&
		normalizeOrigin(c.PublicOrigin) != normalizeOrigin(c.WebAuthnRPOrigin) {
		errs = append(errs, fmt.Errorf("WEBAUTHN_RP_ORIGIN (%s) 必须与 PUBLIC_ORIGIN (%s) 一致", c.WebAuthnRPOrigin, c.PublicOrigin))
	}
	if c.EmbeddingDim <= 0 {
		errs = append(errs, fmt.Errorf("EMBEDDING_DIM 必须为正整数，实际 %d", c.EmbeddingDim))
	}
	if err := validateProxy(c.AIProxy); err != nil {
		errs = append(errs, fmt.Errorf("AI_PROXY 非法：%w", err))
	}
	if err := validateProxy(c.ETLProxy); err != nil {
		errs = append(errs, fmt.Errorf("ETL_PROXY 非法：%w", err))
	}
	return errors.Join(errs...)
}

// normalizeOrigin 归一化来源：去掉尾斜杠，用于比较两个 origin 是否等价。
func normalizeOrigin(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

// parseOTPEncryptionKey 解析 OTP 密钥：支持 64 位 hex 或 32 字节明文，必须恰好 32 字节。
// 错误信息不会包含密钥内容，避免密钥泄漏到日志。
func parseOTPEncryptionKey(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("OTP_ENCRYPTION_KEY 未设置")
	}
	if len(s) == 64 {
		b, err := hex.DecodeString(s)
		if err != nil {
			return nil, errors.New("OTP_ENCRYPTION_KEY 格式非法：期望 64 位 hex 或 32 字节明文")
		}
		return b, nil
	}
	if len(s) == 32 {
		return []byte(s), nil
	}
	return nil, fmt.Errorf("OTP_ENCRYPTION_KEY 长度非法：期望 32 字节（64 位 hex 或 32 字节明文），实际 %d 字节", len(s))
}

// envString 读取字符串环境变量，未设置或为空时返回默认值。
func envString(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

// envList 读取逗号分隔的环境变量，未设置或为空时返回默认值。
func envList(getenv func(string) string, key string, def []string) []string {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return def
	}
	return out
}

// envDuration 读取时长环境变量，未设置时返回默认值；非法值记入 errs。
func envDuration(getenv func(string) string, key string, def time.Duration, errs *[]error) time.Duration {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s 不是合法的时长：%q", key, raw))
		return def
	}
	return d
}

// envInt 读取整数环境变量，未设置时返回默认值；非法值记入 errs。
func envInt(getenv func(string) string, key string, def int, errs *[]error) int {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s 不是合法的整数：%q", key, raw))
		return def
	}
	return n
}

// envBool 读取布尔环境变量，未设置时返回默认值；非法值记入 errs。
func envBool(getenv func(string) string, key string, def bool, errs *[]error) bool {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s 不是合法的布尔值：%q", key, raw))
		return def
	}
	return b
}

// validateHTTPURL 校验必须是带主机名的 http(s) 绝对 URL。
func validateHTTPURL(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return errors.New("未设置")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("不是合法的 URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("必须是 http(s) 绝对 URL")
	}
	if u.Host == "" {
		return errors.New("缺少主机名")
	}
	return nil
}

// validateProxy 校验代理地址：留空表示直连，否则协议必须是 http/https/socks5/socks5h。
func validateProxy(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return errors.New("不是合法的 URL")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return nil
	}
	return fmt.Errorf("不支持的代理协议 %q（支持 http/https/socks5/socks5h）", u.Scheme)
}
