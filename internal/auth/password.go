// Package auth 负责谛听的认证基础能力：密码哈希、会话管理与登录限流。
//
// 本包不依赖 HTTP 框架，方便单独测试与复用；Web 层在 internal/api 里编排这些能力。
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id 参数（设计文档 §7：Argon2id，m=64MB，t=3，p=4）。
const (
	// argon2Time 是 Argon2 的迭代次数。
	argon2Time uint32 = 3
	// argon2Memory 是 Argon2 的内存开销（KiB），即 64 MiB。
	argon2Memory uint32 = 64 * 1024
	// argon2Threads 是 Argon2 的并行度。
	argon2Threads uint8 = 4
	// argon2KeyLen 是派生密钥长度（字节）。
	argon2KeyLen uint32 = 32
	// argon2SaltLen 是随机盐长度（字节）。
	argon2SaltLen = 16
)

// maxArgon2Memory 限制校验时允许的内存开销，防止被篡改的哈希撑爆内存。
const maxArgon2Memory uint32 = 1 << 20 // 1 GiB

// HashPassword 用 Argon2id 哈希密码，返回编码后的字符串。
//
// 编码格式：$argon2id$v=19$m=65536,t=3,p=4$<base64 salt>$<base64 hash>。
// 盐来自 crypto/rand，因此同一密码每次哈希的结果都不同。
//
// 密码强度（长度等）由调用方校验，本函数不拒绝空串。
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("生成盐失败：%w", err)
	}

	sum := argon2.IDKey([]byte(pw), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)

	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argon2Memory, argon2Time, argon2Threads,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(sum),
	), nil
}

// VerifyPassword 校验密码是否与编码后的哈希匹配。
//
// 编码格式非法、参数越界或密码不匹配时一律返回 false，绝不 panic。
func VerifyPassword(encoded, pw string) bool {
	memory, iterations, threads, salt, want, ok := decodeHash(encoded)
	if !ok {
		return false
	}

	got := argon2.IDKey([]byte(pw), salt, iterations, memory, threads, uint32(len(want)))
	return subtle.ConstantTimeCompare(want, got) == 1
}

// decodeHash 解析编码后的哈希，任何异常都返回 ok=false。
func decodeHash(encoded string) (memory uint32, iterations uint32, threads uint8, salt []byte, hash []byte, ok bool) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 {
		return 0, 0, 0, nil, nil, false
	}
	// parts[0] 是 "$argon2id" 前的空串。
	if parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return 0, 0, 0, nil, nil, false
	}

	memory, iterations, threads, ok = decodeParams(parts[3])
	if !ok {
		return 0, 0, 0, nil, nil, false
	}

	salt, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return 0, 0, 0, nil, nil, false
	}
	hash, err = base64.StdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 {
		return 0, 0, 0, nil, nil, false
	}

	return memory, iterations, threads, salt, hash, true
}

// decodeParams 解析 "m=65536,t=3,p=4" 形式的参数段。
func decodeParams(raw string) (memory uint32, iterations uint32, threads uint8, ok bool) {
	for _, item := range strings.Split(raw, ",") {
		key, value, found := strings.Cut(item, "=")
		if !found {
			return 0, 0, 0, false
		}
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		if err != nil {
			return 0, 0, 0, false
		}
		switch strings.TrimSpace(key) {
		case "m":
			memory = uint32(n)
		case "t":
			iterations = uint32(n)
		case "p":
			threads = uint8(n)
		default:
			return 0, 0, 0, false
		}
	}

	if memory == 0 || iterations == 0 || threads == 0 {
		return 0, 0, 0, false
	}
	if memory > maxArgon2Memory {
		return 0, 0, 0, false
	}
	return memory, iterations, threads, true
}
