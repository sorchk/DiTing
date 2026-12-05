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
