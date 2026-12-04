package config

import (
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
			return "postgres://tianshu:tianshu@localhost:5432/tianshu"
		case "OTP_ENCRYPTION_KEY":
			// 32 字节明文
			return "0123456789abcdef0123456789abcdef"
		}
		return ""
	}
}

func TestLoadFromEnv_Defaults(t *testing.T) {
	// 不设置任何环境变量：必填项缺失会报错，但返回值已填入默认值，便于诊断。
	c, err := LoadFromEnv(func(string) string { return "" })
	if c == nil {
		t.Fatal("期望返回非 nil 的 *Config（用于检查默认值）")
	}
	if err == nil {
		t.Error("期望缺少必填项 DATABASE_URL 时返回错误")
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
	if c.WebAuthnRPName != "天枢" {
		t.Errorf("WebAuthnRPName = %q，期望 %q", c.WebAuthnRPName, "天枢")
	}
	if c.LogLevel != "info" {
		t.Errorf("LogLevel = %q，期望 %q", c.LogLevel, "info")
	}
	if !reflect.DeepEqual(c.ETLSources, []string{"cvelistv5", "nvd", "osv", "cnnvd"}) {
		t.Errorf("ETLSources = %v，期望四个默认源", c.ETLSources)
	}
	if !reflect.DeepEqual(c.ETLOsvEcosystems, []string{"npm", "pypi", "go", "maven", "debian", "alpine"}) {
		t.Errorf("ETLOsvEcosystems = %v，期望六个默认生态", c.ETLOsvEcosystems)
	}
	if !reflect.DeepEqual(c.MCPAllowedOrigins, []string{c.PublicOrigin}) {
		t.Errorf("MCPAllowedOrigins = %v，期望默认等于 PUBLIC_ORIGIN", c.MCPAllowedOrigins)
	}
}

func TestLoadFromEnv_MissingDatabaseURL(t *testing.T) {
	_, err := LoadFromEnv(func(string) string { return "" })
	if err == nil {
		t.Fatal("期望缺少 DATABASE_URL 时返回错误")
	}
	if !strings.Contains(err.Error(), "DATABASE_URL") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "DATABASE_URL")
	}
}

func TestLoadFromEnv_OTPKeyMustBe32Bytes(t *testing.T) {
	_, err := LoadFromEnv(func(k string) string {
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
	if !strings.Contains(err.Error(), "OTP_ENCRYPTION_KEY") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "OTP_ENCRYPTION_KEY")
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

func TestLoadFromEnv_PublicOriginMustBeAbsoluteURL(t *testing.T) {
	_, err := LoadFromEnv(validEnv(map[string]string{"PUBLIC_ORIGIN": "not-a-url"}))
	if err == nil {
		t.Fatal("期望 PUBLIC_ORIGIN 非绝对 URL 时返回错误")
	}
	if !strings.Contains(err.Error(), "PUBLIC_ORIGIN") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "PUBLIC_ORIGIN")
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
	_, err := LoadFromEnv(validEnv(map[string]string{"ETL_SYNC_INTERVAL": "not-a-duration"}))
	if err == nil {
		t.Fatal("期望非法的 ETL_SYNC_INTERVAL 返回错误")
	}
	if !strings.Contains(err.Error(), "ETL_SYNC_INTERVAL") {
		t.Errorf("错误信息 = %q，期望包含 %q", err.Error(), "ETL_SYNC_INTERVAL")
	}

	_, err = LoadFromEnv(validEnv(map[string]string{"EMBEDDING_DIM": "abc"}))
	if err == nil {
		t.Fatal("期望非法的 EMBEDDING_DIM 返回错误")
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

func TestLoad(t *testing.T) {
	// Load 走 os.Getenv；未设置任何变量时同样应报错并给出默认值。
	c, err := Load()
	if c == nil {
		t.Fatal("期望返回非 nil 的 *Config")
	}
	if c.BindAddr != "127.0.0.1:9191" {
		t.Errorf("BindAddr = %q，期望 %q", c.BindAddr, "127.0.0.1:9191")
	}
	if err == nil {
		t.Log("当前环境已提供全部必填项，校验通过")
	}
}
