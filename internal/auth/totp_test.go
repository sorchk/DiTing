package auth

import (
	"strings"
	"testing"
	"time"
)

// rfc6238Secret 是 RFC 6238 附录 B 使用的测试密钥（base32 编码）。
//
// 原始密钥是 ASCII "12345678901234567890"。
const rfc6238Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

// TestTOTPCodeRFC6238Vectors 用 RFC 6238 的官方测试向量校验实现。
//
// 向量给的是 8 位验证码；本实现是 6 位，取前 6 位即可对上。
func TestTOTPCodeRFC6238Vectors(t *testing.T) {
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}

	for _, tc := range cases {
		at := time.Unix(tc.unix, 0)
		got, err := TOTPCode(rfc6238Secret, at)
		if err != nil {
			t.Fatalf("T= %d 计算验证码失败：%v", tc.unix, err)
		}
		if got != tc.want {
			t.Errorf("T=%d 期望 %s，实际 %s", tc.unix, tc.want, got)
		}
	}
}

// TestTOTPValidateAcceptsCurrentWindow 校验当前时刻的验证码能通过。
func TestTOTPValidateAcceptsCurrentWindow(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	code, err := TOTPCode(secret, time.Now())
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	ok, err := ValidateTOTP(secret, code, time.Now())
	if err != nil {
		t.Fatalf("校验失败：%v", err)
	}
	if !ok {
		t.Fatal("当前验证码应校验通过")
	}
}

// TestTOTPValidateRejectsStaleCode 校验过期的验证码不能通过。
func TestTOTPValidateRejectsStaleCode(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	// 10 分钟前：远超 ±1 步的容忍范围。
	code, err := TOTPCode(secret, time.Now().Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("计算验证码失败：%v", err)
	}
	ok, err := ValidateTOTP(secret, code, time.Now())
	if err != nil {
		t.Fatalf("校验失败：%v", err)
	}
	if ok {
		t.Fatal("10 分钟前的验证码不应通过")
	}
}

// TestTOTPValidateToleratesSmallSkew 校验 ±1 步的时钟漂移能容忍。
func TestTOTPValidateToleratesSmallSkew(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	for _, skew := range []time.Duration{-25 * time.Second, 20 * time.Second} {
		code, err := TOTPCode(secret, time.Now().Add(skew))
		if err != nil {
			t.Fatalf("计算验证码失败：%v", err)
		}
		ok, err := ValidateTOTP(secret, code, time.Now())
		if err != nil {
			t.Fatalf("校验失败：%v", err)
		}
		if !ok {
			t.Errorf("偏差 %v 的验证码应能通过", skew)
		}
	}
}

// TestTOTPValidateRejectsWrongCode 校验错误验证码不能通过。
func TestTOTPValidateRejectsWrongCode(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	ok, err := ValidateTOTP(secret, "000000", time.Now())
	if err != nil {
		t.Fatalf("校验失败：%v", err)
	}
	if ok {
		t.Fatal("错误验证码不应通过")
	}
}

// TestTOTPValidateRejectsGarbage 校验空输入与非法密钥。
func TestTOTPValidateRejectsGarbage(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("生成密钥失败：%v", err)
	}
	if ok, _ := ValidateTOTP(secret, "", time.Now()); ok {
		t.Error("空验证码不应通过")
	}
	if ok, _ := ValidateTOTP(secret, "abcdef", time.Now()); ok {
		t.Error("非数字验证码不应通过")
	}
	if _, err := ValidateTOTP("not-base32!!", "123456", time.Now()); err == nil {
		t.Error("非法密钥应返回错误")
	}
}

// TestNormalizeOTPCode 校验输入规整。
func TestNormalizeOTPCode(t *testing.T) {
	cases := map[string]string{
		"123456":  "123456",
		"123 456": "123456",
		"123-456": "123456",
		"abc":     "",
		"":        "",
	}
	for in, want := range cases {
		if got := NormalizeOTPCode(in); got != want {
			t.Errorf("NormalizeOTPCode(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestGenerateTOTPSecretFormat 校验密钥格式与唯一性。
func TestGenerateTOTPSecretFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		secret, err := GenerateTOTPSecret()
		if err != nil {
			t.Fatalf("生成密钥失败：%v", err)
		}
		if len(secret) != 32 {
			t.Errorf("密钥长度应为 32（20 字节 base32），实际 %d", len(secret))
		}
		if strings.ContainsAny(secret, "= ") {
			t.Errorf("密钥不应含填充或空格：%q", secret)
		}
		if seen[secret] {
			t.Fatalf("密钥重复：%q", secret)
		}
		seen[secret] = true
	}
}

// TestTOTPProvisioningURI 校验 otpauth URI 的结构。
func TestTOTPProvisioningURI(t *testing.T) {
	uri := TOTPProvisioningURI("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "DiTing", "admin")
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Errorf("URI 前缀不对：%s", uri)
	}
	for _, want := range []string{"secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "issuer=DiTing", "algorithm=SHA1", "digits=6", "period=30"} {
		if !strings.Contains(uri, want) {
			t.Errorf("URI 缺少 %s：%s", want, uri)
		}
	}
}
