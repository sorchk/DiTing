package auth_test

import (
	"strings"
	"testing"

	"github.com/diting/diting/internal/auth"
)

// TestHashPassword_Verify 断言 Argon2id 哈希的编码格式与校验行为。
func TestHashPassword_Verify(t *testing.T) {
	h, err := auth.HashPassword("s3cret")
	if err != nil {
		t.Fatalf("HashPassword 返回错误：%v", err)
	}

	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Errorf("哈希编码前缀不符合约定：%q", h)
	}
	if !auth.VerifyPassword(h, "s3cret") {
		t.Error("正确密码应校验通过")
	}
	if auth.VerifyPassword(h, "wrong") {
		t.Error("错误密码不应校验通过")
	}
}

// TestHashPassword_SaltIsRandom 断言两次哈希不同（随机 salt）。
func TestHashPassword_SaltIsRandom(t *testing.T) {
	h1, err := auth.HashPassword("same-password")
	if err != nil {
		t.Fatalf("HashPassword 返回错误：%v", err)
	}
	h2, err := auth.HashPassword("same-password")
	if err != nil {
		t.Fatalf("HashPassword 返回错误：%v", err)
	}
	if h1 == h2 {
		t.Error("同一密码两次哈希应不同（随机 salt）")
	}
	if !auth.VerifyPassword(h1, "same-password") || !auth.VerifyPassword(h2, "same-password") {
		t.Error("两次哈希都应能校验通过")
	}
}

// TestHashPassword_EmptyPassword 断言空密码也可以哈希（强度校验由调用方负责）。
func TestHashPassword_EmptyPassword(t *testing.T) {
	h, err := auth.HashPassword("")
	if err != nil {
		t.Fatalf("HashPassword 返回错误：%v", err)
	}
	if !auth.VerifyPassword(h, "") {
		t.Error("空密码哈希应能校验通过")
	}
	if auth.VerifyPassword(h, "x") {
		t.Error("非空密码不应通过空密码哈希的校验")
	}
}

// TestVerifyPassword_MalformedReturnsFalse 断言非法编码一律返回 false 且不 panic。
func TestVerifyPassword_MalformedReturnsFalse(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash",
		"$argon2id$",
		"$argon2id$v=19$m=65536,t=3,p=4$onlysalt",
		"$argon2id$v=19$m=65536,t=3,p=4$!!!!$!!!!",
		"$argon2i$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=18$m=65536,t=3,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=abc,t=3,p=4$c2FsdA$aGFzaA",
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA$extra",
	}
	for _, encoded := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("VerifyPassword(%q) panic：%v", encoded, r)
				}
			}()
			if auth.VerifyPassword(encoded, "anything") {
				t.Errorf("VerifyPassword(%q) 应返回 false", encoded)
			}
		}()
	}
}

// TestHashPassword_LongPassword 断言超长密码不会导致哈希失败。
func TestHashPassword_LongPassword(t *testing.T) {
	pw := strings.Repeat("长密码", 64)
	h, err := auth.HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword 返回错误：%v", err)
	}
	if !auth.VerifyPassword(h, pw) {
		t.Error("超长密码应能校验通过")
	}
}
