package auth

import (
	"strings"
	"testing"
)

// TestGenerateRecoveryCodes 校验恢复码的数量、格式与唯一性。
func TestGenerateRecoveryCodes(t *testing.T) {
	codes, err := GenerateRecoveryCodes()
	if err != nil {
		t.Fatalf("生成恢复码失败：%v", err)
	}
	if len(codes) != RecoveryCodeCount {
		t.Fatalf("应生成 %d 个恢复码，实际 %d", RecoveryCodeCount, len(codes))
	}

	seen := map[string]bool{}
	for _, code := range codes {
		parts := strings.Split(code, "-")
		if len(parts) != 2 {
			t.Errorf("恢复码格式应为 XXXX-XXXX：%q", code)
			continue
		}
		for _, part := range parts {
			if len(part) != 4 {
				t.Errorf("恢复码分段长度应为 4：%q", code)
			}
			for _, r := range part {
				if !strings.ContainsRune(recoveryAlphabet, r) {
					t.Errorf("恢复码含非法字符 %q：%q", r, code)
				}
			}
		}
		if seen[code] {
			t.Errorf("恢复码重复：%q", code)
		}
		seen[code] = true
	}
}

// TestNormalizeRecoveryCode 校验输入规整（去横杠、空格、转大写）。
func TestNormalizeRecoveryCode(t *testing.T) {
	cases := map[string]string{
		"ABCD-EFGH":     "ABCDEFGH",
		"abcd-efgh":     "ABCDEFGH",
		"ABCD EFGH":     "ABCDEFGH",
		"  ABCD-EFGH  ": "ABCDEFGH",
		"":              "",
	}
	for in, want := range cases {
		if got := NormalizeRecoveryCode(in); got != want {
			t.Errorf("NormalizeRecoveryCode(%q) = %q，期望 %q", in, got, want)
		}
	}
}

// TestHashRecoveryCode 校验哈希稳定且与格式无关。
func TestHashRecoveryCode(t *testing.T) {
	a := HashRecoveryCode("ABCD-EFGH")
	b := HashRecoveryCode("abcdefgh")
	if a != b {
		t.Errorf("同一恢复码的不同写法应得到同一哈希：%s != %s", a, b)
	}
	if len(a) != 64 {
		t.Errorf("哈希应为 64 位十六进制，实际 %d", len(a))
	}
	if HashRecoveryCode("ABCD-EFGH") == HashRecoveryCode("ABCD-EFGI") {
		t.Error("不同恢复码的哈希不应相同")
	}
}

// TestGenerateRecoveryCodesCount 校验可指定数量的恢复码生成。
func TestGenerateRecoveryCodesCount(t *testing.T) {
	codes, err := GenerateRecoveryCodesCount(3)
	if err != nil {
		t.Fatalf("生成恢复码失败：%v", err)
	}
	if len(codes) != 3 {
		t.Fatalf("应生成 3 个恢复码，实际 %d", len(codes))
	}

	// 别名与主函数行为一致。
	alias, err := GenerateRecoveryCodesN(3)
	if err != nil {
		t.Fatalf("生成恢复码失败：%v", err)
	}
	if len(alias) != 3 {
		t.Fatalf("别名应生成 3 个恢复码，实际 %d", len(alias))
	}

	// 非法数量必须报错。
	if _, err := GenerateRecoveryCodesCount(0); err == nil {
		t.Error("数量为 0 时应报错")
	}
	if _, err := GenerateRecoveryCodesCount(-1); err == nil {
		t.Error("数量为负时应报错")
	}
}

// TestRecovery_VerifyRecoveryCode 校验恢复码命中 / 未命中 / 已使用不命中。
func TestRecovery_VerifyRecoveryCode(t *testing.T) {
	codes, err := GenerateRecoveryCodesCount(2)
	if err != nil {
		t.Fatalf("生成恢复码失败：%v", err)
	}

	usedAt := "2026-12-05T10:00:00Z"
	list := []RecoveryCode{
		{CodeHash: HashRecoveryCode(codes[0]), CreatedAt: "2026-12-05T09:00:00Z", UsedAt: &usedAt},
		{CodeHash: HashRecoveryCode(codes[1]), CreatedAt: "2026-12-05T09:00:00Z"},
	}

	// 命中未使用的码：返回其下标。
	idx, ok := VerifyRecoveryCode(list, codes[1])
	if !ok {
		t.Fatal("未使用的恢复码应命中")
	}
	if idx != 1 {
		t.Errorf("命中下标 = %d，期望 1", idx)
	}

	// 已使用的码不算命中。
	if idx, ok := VerifyRecoveryCode(list, codes[0]); ok {
		t.Errorf("已使用的恢复码不应命中，实际返回下标 %d", idx)
	}

	// 不在列表里的码不命中。
	if idx, ok := VerifyRecoveryCode(list, "ZZZZ-ZZZZ"); ok {
		t.Errorf("列表外的恢复码不应命中，实际返回下标 %d", idx)
	}

	// 空列表不命中。
	if idx, ok := VerifyRecoveryCode(nil, codes[0]); ok {
		t.Errorf("空列表不应命中，实际返回下标 %d", idx)
	}
}
