package config

import (
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// validEnv 返回一组除必填项外全部留空的、足以通过校验的环境变量读取器。
func validEnv(overrides map[string]string) func(string) string {
	return func(key string) string {
		if v, ok := overrides[key]; ok {
			return v
		}
		switch key {
		case "DATABASE_URL":
			return "postgres://diting:diting@localhost:5432/diting"
		case "OTP_ENCRYPTION_KEY":
			// 32 字节明文
			return "0123456789abcdef0123456789abcdef"
		}
		return ""
	}
}

func TestLoadFromEnv_Defaults(t *testing.T) {
	// 只提供必填项，其余环境变量留空，检查默认值。
	c, err := LoadFromEnv(validEnv(nil))
	if err != nil {
		t.Fatalf("期望合法的配置通过校验，实际错误：%v", err)
	}
	if c == nil {
		t.Fatal("期望返回非 nil 的 *Config")
	}

	if c.BindAddr != "127.0.0.1:9191" {
		t.Errorf("BindAddr = %q，期望 %q", c.BindAddr, "127.0.0.1:9191")
	}
	if c.PublicOrigin != "http://localhost:9191" {
		t.Errorf("PublicOrigin = %q，期望 %q", c.PublicOrigin, "http://localhost:9191")
	}
	if c.SessionTTL != 168*time.Hour {
		t.Errorf("SessionTTL = %v，期望 %v", c.SessionTTL, 168*time.Hour)
	}
	if c.EmbeddingDim != 1024 {
		t.Errorf("EmbeddingDim = %d，期望 %d", c.EmbeddingDim, 1024)
	}
	if c.WebAuthnRPID != "localhost" {
		t.Errorf("WebAuthnRPID = %q，期望 %q", c.WebAuthnRPID, "localhost")
	}
	if c.WebAuthnRPOrigin != c.PublicOrigin {
		t.Errorf("WebAuthnRPOrigin = %q，期望等于 PUBLIC_ORIGIN %q", c.WebAuthnRPOrigin, c.PublicOrigin)
	}
	if c.WebAuthnRPName != "谛听" {
		t.Errorf("WebAuthnRPName = %q，期望 %q", c.WebAuthnRPName, "谛听")
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel = %q，期望 %q", c.LogLevel, "info")
	}
	if !reflect.DeepEqual(c.ETLSources, []string{"cvelistv5", "nvd", "osv"}) {
		t.Errorf("ETLSources = %v，期望三个默认源（CNNVD 走手工导入）", c.ETLSources)
	}
	if !reflect.DeepEqual(c.ETLOsvEcosystems, []string{"npm", "pypi", "go", "maven", "debian", "alpine"}) {
		t.Errorf("ETLOsvEcosystems = %v，期望六个默认生态", c.ETLOsvEcosystems)
	}
	if !reflect.DeepEqual(c.MCPAllowedOrigins, []string{c.PublicOrigin}) {
		t.Errorf("MCPAllowedOrigins = %v，期望默认等于 PUBLIC_ORIGIN", c.MCPAllowedOrigins)
	}
}

func TestLoadFromEnv_MissingDatabaseURL(t *testing.T) {
	c, err := LoadFromEnv(func(string) string { return "" })
	if err == nil {
		t.Fatal("期望缺少 DATABASE_URL 时返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "DATABASE_URL")
	}
}

func TestLoadFromEnv_OTPKeyMustBe32Bytes(t *testing.T) {
	c, err := LoadFromEnv(func(k string) string {
		switch k {
		case "DATABASE_URL":
			return "postgres://x/y"
		case "OTP_ENCRYPTION_KEY":
			return "short"
		}
		return ""
	})
	if err == nil {
		t.Fatal("期望 OTP_ENCRYPTION_KEY 长度非法时返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "OTP_ENCRYPTION_KEY") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "OTP_ENCRYPTION_KEY")
	}
	// 同一变量只应出现一条信息：解析阶段已经报出真实长度，不应再冒出冲突的长度描述。
	if !strings.Contains(err.Error(), "实际 5 字节") {
		t.Errorf("错误信息 = %q，期望包含真实长度 %q", err.Error(), "实际 5 字节")
	}
	if strings.Contains(err.Error(), "0 字节") {
		t.Errorf("错误信息 = %q，不应出现与真实长度冲突的 %q", err.Error(), "0 字节")
	}
}

func TestLoadFromEnv_OTPKeyAcceptsHexAndPlaintext(t *testing.T) {
	// 64 位 hex
	hexKey := strings.Repeat("ab", 32)
	c, err := LoadFromEnv(validEnv(map[string]string{"OTP_ENCRYPTION_KEY": hexKey}))
	if err != nil {
		t.Fatalf("期望 64 位 hex 校验通过，实际错误：%v", err)
	}
	if len(c.OTPEncryptionKey) != 32 {
		t.Errorf("OTPEncryptionKey 长度 = %d，期望 32", len(c.OTPEncryptionKey))
	}

	// 32 字节明文
	plain := strings.Repeat("x", 32)
	c, err = LoadFromEnv(validEnv(map[string]string{"OTP_ENCRYPTION_KEY": plain}))
	if err != nil {
		t.Fatalf("期望 32 字节明文校验通过，实际错误：%v", err)
	}
	if string(c.OTPEncryptionKey) != plain {
		t.Errorf("OTPEncryptionKey = %q，期望 %q", string(c.OTPEncryptionKey), plain)
	}
}

func TestLoadFromEnv_OTPKeyMustBeHexWhen64Chars(t *testing.T) {
	// 64 个字符但不是合法 hex
	c, err := LoadFromEnv(validEnv(map[string]string{"OTP_ENCRYPTION_KEY": strings.Repeat("z", 64)}))
	if err == nil {
		t.Fatal("期望 64 位非 hex 的 OTP_ENCRYPTION_KEY 返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "OTP_ENCRYPTION_KEY") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "OTP_ENCRYPTION_KEY")
	}
}

func TestLoadFromEnv_PublicOriginMustBeAbsoluteURL(t *testing.T) {
	c, err := LoadFromEnv(validEnv(map[string]string{"PUBLIC_ORIGIN": "not-a-url"}))
	if err == nil {
		t.Fatal("期望 PUBLIC_ORIGIN 非绝对 URL 时返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "PUBLIC_ORIGIN") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "PUBLIC_ORIGIN")
	}
}

func TestLoadFromEnv_WebAuthnRPOriginMustMatchPublicOrigin(t *testing.T) {
	// 两者不同 → 报错且错误信息含 WEBAUTHN_RP_ORIGIN
	c, err := LoadFromEnv(validEnv(map[string]string{
		"PUBLIC_ORIGIN":      "https://a.example.com",
		"WEBAUTHN_RP_ORIGIN": "https://b.example.com",
	}))
	if err == nil {
		t.Fatal("期望 WEBAUTHN_RP_ORIGIN 与 PUBLIC_ORIGIN 不一致时返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "WEBAUTHN_RP_ORIGIN") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "WEBAUTHN_RP_ORIGIN")
	}

	// 两者相同 → 无该错误
	if _, err := LoadFromEnv(validEnv(map[string]string{
		"PUBLIC_ORIGIN":      "https://a.example.com",
		"WEBAUTHN_RP_ORIGIN": "https://a.example.com",
	})); err != nil {
		t.Errorf("期望相同的 origin 通过校验，实际错误：%v", err)
	}

	// 仅尾斜杠不同 → 视为相同，不报错
	if _, err := LoadFromEnv(validEnv(map[string]string{
		"PUBLIC_ORIGIN":      "https://a.example.com",
		"WEBAUTHN_RP_ORIGIN": "https://a.example.com/",
	})); err != nil {
		t.Errorf("期望仅尾斜杠不同的 origin 通过校验，实际错误：%v", err)
	}
}

func TestLoadFromEnv_Overrides(t *testing.T) {
	c, err := LoadFromEnv(validEnv(map[string]string{
		"BIND_ADDR":         "0.0.0.0:8080",
		"ETL_SYNC_INTERVAL": "6h",
		"EMBEDDING_DIM":     "768",
	}))
	if err != nil {
		t.Fatalf("期望合法的配置通过校验，实际错误：%v", err)
	}
	if c.BindAddr != "0.0.0.0:8080" {
		t.Errorf("BindAddr = %q，期望 %q", c.BindAddr, "0.0.0.0:8080")
	}
	if c.ETLSyncInterval != 6*time.Hour {
		t.Errorf("ETLSyncInterval = %v，期望 %v", c.ETLSyncInterval, 6*time.Hour)
	}
	if c.EmbeddingDim != 768 {
		t.Errorf("EmbeddingDim = %d，期望 %d", c.EmbeddingDim, 768)
	}
}

func TestLoadFromEnv_InvalidDurationAndInt(t *testing.T) {
	c, err := LoadFromEnv(validEnv(map[string]string{"ETL_SYNC_INTERVAL": "not-a-duration"}))
	if err == nil {
		t.Fatal("期望非法的 ETL_SYNC_INTERVAL 返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "ETL_SYNC_INTERVAL") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "ETL_SYNC_INTERVAL")
	}

	c, err = LoadFromEnv(validEnv(map[string]string{"EMBEDDING_DIM": "abc"}))
	if err == nil {
		t.Fatal("期望非法的 EMBEDDING_DIM 返回错误")
	}
	if c != nil {
		t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
	}
	if !strings.Contains(err.Error(), "EMBEDDING_DIM") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "EMBEDDING_DIM")
	}
}

func TestLoadFromEnv_ListValues(t *testing.T) {
	c, err := LoadFromEnv(validEnv(map[string]string{
		"MCP_ALLOWED_ORIGINS": "http://a.example.com, http://b.example.com",
		"ETL_SOURCES":         "nvd,osv",
	}))
	if err != nil {
		t.Fatalf("期望合法配置通过校验，实际错误：%v", err)
	}
	if !reflect.DeepEqual(c.MCPAllowedOrigins, []string{"http://a.example.com", "http://b.example.com"}) {
		t.Errorf("MCPAllowedOrigins = %v，期望两个来源", c.MCPAllowedOrigins)
	}
	if !reflect.DeepEqual(c.ETLSources, []string{"nvd", "osv"}) {
		t.Errorf("ETLSources = %v，期望 [nvd osv]", c.ETLSources)
	}
}

func TestValidate(t *testing.T) {
	base := func() *Config {
		return &Config{
			BindAddr:         "127.0.0.1:9191",
			PublicOrigin:     "http://localhost:9191",
			WebAuthnRPOrigin: "http://localhost:9191",
			DatabaseURL:      "postgres://diting@localhost:5432/diting",
			OTPEncryptionKey: []byte(strings.Repeat("k", 32)),
			EmbeddingDim:     1024,
		}
	}

	t.Run("合法配置通过校验", func(t *testing.T) {
		if err := base().Validate(); err != nil {
			t.Errorf("期望通过校验，实际错误：%v", err)
		}
	})

	t.Run("AI_PROXY 协议非法", func(t *testing.T) {
		c := base()
		c.AIProxy = "ftp://proxy.example.com:21"
		err := c.Validate()
		if err == nil {
			t.Fatal("期望非法代理协议返回错误")
		}
		if !strings.Contains(err.Error(), "AI_PROXY") {
			t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "AI_PROXY")
		}
	})

	t.Run("ETL_PROXY 协议非法", func(t *testing.T) {
		c := base()
		c.ETLProxy = "gopher://proxy.example.com"
		err := c.Validate()
		if err == nil {
			t.Fatal("期望非法代理协议返回错误")
		}
		if !strings.Contains(err.Error(), "ETL_PROXY") {
			t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "ETL_PROXY")
		}
	})

	t.Run("OTP 密钥长度非法", func(t *testing.T) {
		c := base()
		c.OTPEncryptionKey = []byte("short")
		err := c.Validate()
		if err == nil {
			t.Fatal("期望长度非法的 OTP 密钥返回错误")
		}
		if !strings.Contains(err.Error(), "OTP_ENCRYPTION_KEY") {
			t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "OTP_ENCRYPTION_KEY")
		}
		if !strings.Contains(err.Error(), "实际 5 字节") {
			t.Errorf("错误信息 = %q，期望包含真实长度 %q", err.Error(), "实际 5 字节")
		}
	})

	t.Run("WEBAUTHN_RP_ORIGIN 与 PUBLIC_ORIGIN 不一致", func(t *testing.T) {
		c := base()
		c.WebAuthnRPOrigin = "https://other.example.com"
		err := c.Validate()
		if err == nil {
			t.Fatal("期望 origin 不一致返回错误")
		}
		if !strings.Contains(err.Error(), "WEBAUTHN_RP_ORIGIN") {
			t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "WEBAUTHN_RP_ORIGIN")
		}
	})
}

// TestLoadFromEnv_BackfillOptions 自动回填参数的默认值、覆盖与非法值处理。
func TestLoadFromEnv_BackfillOptions(t *testing.T) {
	t.Run("默认值", func(t *testing.T) {
		c, err := LoadFromEnv(validEnv(nil))
		if err != nil {
			t.Fatalf("期望合法配置通过校验，实际错误：%v", err)
		}
		if !c.EmbeddingAutoBackfill {
			t.Error("自动回填默认应开启")
		}
		if c.EmbeddingBackfillWorkers != 4 {
			t.Errorf("并发数默认应为 4，实际 %d", c.EmbeddingBackfillWorkers)
		}
		if c.EmbeddingBackfillBatch != 32 {
			t.Errorf("批量默认应为 32，实际 %d", c.EmbeddingBackfillBatch)
		}
		if c.EmbeddingBackfillMaxAttempts != 3 {
			t.Errorf("重试上限默认应为 3，实际 %d", c.EmbeddingBackfillMaxAttempts)
		}
		if c.EmbeddingBackfillBackoff != 10*time.Second {
			t.Errorf("退避默认应为 10s，实际 %s", c.EmbeddingBackfillBackoff)
		}
		if c.EmbeddingBackfillIdleInterval != 5*time.Second {
			t.Errorf("空闲轮询间隔默认应为 5s，实际 %s", c.EmbeddingBackfillIdleInterval)
		}
	})

	t.Run("可覆盖", func(t *testing.T) {
		c, err := LoadFromEnv(validEnv(map[string]string{
			"EMBEDDING_AUTO_BACKFILL":          "false",
			"EMBEDDING_BACKFILL_WORKERS":       "8",
			"EMBEDDING_BACKFILL_BATCH":         "64",
			"EMBEDDING_BACKFILL_MAX_ATTEMPTS":  "5",
			"EMBEDDING_BACKFILL_BACKOFF":       "1m",
			"EMBEDDING_BACKFILL_IDLE_INTERVAL": "30s",
		}))
		if err != nil {
			t.Fatalf("期望合法配置通过校验，实际错误：%v", err)
		}
		if c.EmbeddingAutoBackfill {
			t.Error("EMBEDDING_AUTO_BACKFILL=false 时应关闭自动回填")
		}
		if c.EmbeddingBackfillWorkers != 8 || c.EmbeddingBackfillBatch != 64 {
			t.Errorf("并发/批量覆盖失败：workers=%d batch=%d", c.EmbeddingBackfillWorkers, c.EmbeddingBackfillBatch)
		}
		if c.EmbeddingBackfillMaxAttempts != 5 {
			t.Errorf("重试上限覆盖失败，实际 %d", c.EmbeddingBackfillMaxAttempts)
		}
		if c.EmbeddingBackfillBackoff != time.Minute {
			t.Errorf("退避覆盖失败，实际 %s", c.EmbeddingBackfillBackoff)
		}
		if c.EmbeddingBackfillIdleInterval != 30*time.Second {
			t.Errorf("空闲轮询间隔覆盖失败，实际 %s", c.EmbeddingBackfillIdleInterval)
		}
	})

	t.Run("非法值报错", func(t *testing.T) {
		if _, err := LoadFromEnv(validEnv(map[string]string{
			"EMBEDDING_AUTO_BACKFILL":    "开",
			"EMBEDDING_BACKFILL_WORKERS": "四",
		})); err == nil {
			t.Fatal("期望非法回填参数返回错误")
		}
	})

	t.Run("非正数回落默认值", func(t *testing.T) {
		c, err := LoadFromEnv(validEnv(map[string]string{
			"EMBEDDING_BACKFILL_WORKERS":       "0",
			"EMBEDDING_BACKFILL_BATCH":         "-1",
			"EMBEDDING_BACKFILL_MAX_ATTEMPTS":  "0",
			"EMBEDDING_BACKFILL_IDLE_INTERVAL": "0s",
		}))
		if err != nil {
			t.Fatalf("非正数应回落默认值而不是报错，实际错误：%v", err)
		}
		if c.EmbeddingBackfillWorkers != 4 || c.EmbeddingBackfillBatch != 32 ||
			c.EmbeddingBackfillMaxAttempts != 3 || c.EmbeddingBackfillIdleInterval != 5*time.Second {
			t.Errorf("非正数未回落默认值：%+v", c)
		}
	})
}

func TestLoad(t *testing.T) {
	// Load 走 os.Getenv，结果取决于宿主环境；这里只校验契约：
	// 成功时返回非 nil 配置，失败时返回 nil 配置与错误。
	c, err := Load()
	if err != nil {
		if c != nil {
			t.Errorf("期望校验失败时返回 nil 配置，实际返回 %+v", c)
		}
		return
	}
	if c == nil {
		t.Fatal("期望返回非 nil 的 *Config")
	}
	if os.Getenv("BIND_ADDR") == "" && c.BindAddr != "127.0.0.1:9191" {
		t.Errorf("BindAddr = %q，期望 %q", c.BindAddr, "127.0.0.1:9191")
	}
}

// TestDatabaseURL 覆盖只解析数据库连接串的轻量入口。
func TestDatabaseURL(t *testing.T) {
	cases := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{name: "未设置", value: "", wantErr: true},
		{name: "只有空白", value: "   \t ", wantErr: true},
		{name: "正常值", value: "postgres://diting:diting@localhost:5432/diting", want: "postgres://diting:diting@localhost:5432/diting"},
		{name: "前后空白被去除", value: "  postgres://diting:diting@localhost:5432/diting\n", want: "postgres://diting:diting@localhost:5432/diting"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := DatabaseURL(func(key string) string {
				if key == "DATABASE_URL" {
					return c.value
				}
				return ""
			})
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望报错，实际返回 %q", got)
				}
				if !strings.Contains(err.Error(), "DATABASE_URL") {
					t.Errorf("错误信息应包含 DATABASE_URL，实际：%v", err)
				}
				if got != "" {
					t.Errorf("出错时不应返回连接串，实际 %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("期望无错误，实际：%v", err)
			}
			if got != c.want {
				t.Errorf("DatabaseURL = %q，期望 %q", got, c.want)
			}
		})
	}
}
