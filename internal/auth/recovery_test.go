package auth_test

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// recoveryCodePattern 是恢复码的形状：两组各 4 位字符，中间一个连字符。
var recoveryCodePattern = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{4}$`)

// TestGenerateRecoveryCodes_Count 断言生成的恢复码数量正确。
func TestGenerateRecoveryCodes_Count(t *testing.T) {
	codes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes 返回错误：%v", err)
	}
	if len(codes) != auth.RecoveryCodeCount {
		t.Errorf("恢复码数 = %d，期望 %d", len(codes), auth.RecoveryCodeCount)
	}
}

// TestGenerateRecoveryCodes_Format 断言恢复码的形状与字符集。
func TestGenerateRecoveryCodes_Format(t *testing.T) {
	codes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes 返回错误：%v", err)
	}
	for _, code := range codes {
		if !recoveryCodePattern.MatchString(code) {
			t.Errorf("恢复码 %q 的形状不符合 XXXX-XXXX", code)
		}
		// 易混字符（0/O/1/I/L）不应出现。
		for _, bad := range []string{"0", "O", "1", "I", "L"} {
			if strings.Contains(code, bad) {
				t.Errorf("恢复码 %q 含易混字符 %q", code, bad)
			}
		}
	}
}

// TestGenerateRecoveryCodes_Unique 断言恢复码互不相同。
func TestGenerateRecoveryCodes_Unique(t *testing.T) {
	codes, err := auth.GenerateRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes 返回错误：%v", err)
	}
	seen := map[string]bool{}
	for _, code := range codes {
		if seen[code] {
			t.Errorf("恢复码 %q 重复", code)
		}
		seen[code] = true
	}
}

// TestGenerateRecoveryCodes_InvalidCount 断言非正数量返回错误。
func TestGenerateRecoveryCodes_InvalidCount(t *testing.T) {
	if _, err := auth.GenerateRecoveryCodes(0); err == nil {
		t.Error("数量为 0 时应返回错误")
	}
	if _, err := auth.GenerateRecoveryCodes(-1); err == nil {
		t.Error("数量为负数时应返回错误")
	}
}

// TestNormalizeRecoveryCode 断言输入规整：去横杠、空格并转大写。
func TestNormalizeRecoveryCode(t *testing.T) {
	cases := map[string]string{
		"ABCD-EFGH":     "ABCDEFGH",
		"abcd-efgh":     "ABCDEFGH",
		"ABCD EFGH":     "ABCDEFGH",
		"  ABCD-EFGH  ": "ABCDEFGH",
		"":              "",
	}
	for in, want := range cases {
		if got := auth.NormalizeRecoveryCode(in); got != want {
			t.Errorf("NormalizeRecoveryCode(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestHashRecoveryCode 断言哈希是 SHA-256 十六进制值，且与已知值一致。
func TestHashRecoveryCode(t *testing.T) {
	// 哈希基于规整后的码（去横杠、转大写），因此手抄时少写横杠也能用。
	// printf 'ABCD1234' | sha256sum
	const want = "1635c8525afbae58c37bede3c9440844e9143727cc7c160bed665ec378d8a262"
	if got := auth.HashRecoveryCode("ABCD-1234"); got != want {
		t.Errorf("HashRecoveryCode = %q，期望 %q", got, want)
	}
	// 大小写与横杠的差异不应影响哈希。
	if auth.HashRecoveryCode("abcd-1234") != want {
		t.Error("不同大小写的恢复码不应得到不同哈希")
	}
	if len(auth.HashRecoveryCode("ABCD-1234")) != 64 {
		t.Error("哈希应为 64 位十六进制")
	}
	if auth.HashRecoveryCode("ABCD-1234") == auth.HashRecoveryCode("ABCD-1235") {
		t.Error("不同恢复码的哈希不应相同")
	}
}

// TestVerifyRecoveryCode_Match 断言能命中未使用的恢复码。
func TestVerifyRecoveryCode_Match(t *testing.T) {
	created := time.Now().UTC().Format(time.RFC3339)
	list := []auth.RecoveryCode{
		{CodeHash: auth.HashRecoveryCode("AAAA-AAAA"), CreatedAt: created},
		{CodeHash: auth.HashRecoveryCode("BBBB-BBBB"), CreatedAt: created},
	}

	idx, ok := auth.VerifyRecoveryCode(list, "BBBB-BBBB")
	if !ok {
		t.Fatal("应命中第二个恢复码")
	}
	if idx != 1 {
		t.Errorf("命中下标 = %d，期望 1", idx)
	}
}

// TestVerifyRecoveryCode_UsedCodeRejected 断言已使用的恢复码不再命中。
func TestVerifyRecoveryCode_UsedCodeRejected(t *testing.T) {
	created := time.Now().UTC().Format(time.RFC3339)
	used := created
	list := []auth.RecoveryCode{
		{CodeHash: auth.HashRecoveryCode("AAAA-AAAA"), CreatedAt: created, UsedAt: &used},
	}

	if _, ok := auth.VerifyRecoveryCode(list, "AAAA-AAAA"); ok {
		t.Error("已使用的恢复码不应命中")
	}
}

// TestVerifyRecoveryCode_Miss 断言不匹配的恢复码不命中。
func TestVerifyRecoveryCode_Miss(t *testing.T) {
	list := []auth.RecoveryCode{
		{CodeHash: auth.HashRecoveryCode("AAAA-AAAA"), CreatedAt: "2026-12-05T00:00:00Z"},
	}

	if _, ok := auth.VerifyRecoveryCode(list, "ZZZZ-ZZZZ"); ok {
		t.Error("不匹配的恢复码不应命中")
	}
	if _, ok := auth.VerifyRecoveryCode(nil, "AAAA-AAAA"); ok {
		t.Error("空列表不应命中")
	}
}

// TestRecoveryCodes_StoredUnderAuthKey 断言恢复码存在 system_settings 的 auth.recovery_codes 键下。
//
// 存储的是哈希而不是明文：明文只在生成时展示一次。
func TestRecoveryCodes_StoredUnderAuthKey(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	codes, err := auth.GenerateRecoveryCodes(3)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes 返回错误：%v", err)
	}
	created := time.Now().UTC().Format(time.RFC3339)
	list := make([]auth.RecoveryCode, 0, len(codes))
	for _, code := range codes {
		list = append(list, auth.RecoveryCode{
			CodeHash:  auth.HashRecoveryCode(code),
			CreatedAt: created,
		})
	}
	if err := auth.SaveRecoveryCodes(ctx, svc, list); err != nil {
		t.Fatalf("写入恢复码失败：%v", err)
	}

	loaded, err := auth.LoadRecoveryCodes(ctx, svc)
	if err != nil {
		t.Fatalf("读取恢复码失败：%v", err)
	}
	if len(loaded) != len(list) {
		t.Fatalf("读回恢复码数 = %d，期望 %d", len(loaded), len(list))
	}

	var raw []byte
	if err := pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = $1`, settings.KeyAuthRecoveryCodes).Scan(&raw); err != nil {
		t.Fatalf("读取 %s 失败：%v", settings.KeyAuthRecoveryCodes, err)
	}
	text := string(raw)
	for _, code := range codes {
		if strings.Contains(text, code) {
			t.Errorf("库里存了恢复码明文 %q", code)
		}
	}
}
