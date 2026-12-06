package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// 恢复码参数（设计文档 §7）。
const (
	// RecoveryCodeCount 是每次生成/重新生成的恢复码数量。
	RecoveryCodeCount = 8
	// recoveryCodeGroups 是每组码的字符段数。
	recoveryCodeGroups = 2
	// recoveryCodeGroupLen 是每段的字符数。
	recoveryCodeGroupLen = 4
)

// recoveryAlphabet 是恢复码字符表。
//
// 用 Crockford base32 的字母表：去掉了容易看错的 I、L、O、U，
// 用户手抄恢复码时不会把 1 当成 I、0 当成 O。
const recoveryAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// ErrInvalidRecoveryCode 表示恢复码格式不合法。
var ErrInvalidRecoveryCode = errors.New("恢复码格式不正确")

// RecoveryCode 是一条已保存的恢复码记录。
//
// 单用户模式下不再有 user_recovery_codes 表：恢复码存在
// system_settings 的 auth.recovery_codes（JSON 数组）里，只存哈希。
type RecoveryCode struct {
	// CodeHash 是恢复码的 SHA-256 十六进制值。
	CodeHash string `json:"code_hash"`
	// CreatedAt 是生成时间（RFC3339）。
	CreatedAt string `json:"created_at"`
	// UsedAt 是使用时间（RFC3339）；未使用为 nil。
	UsedAt *string `json:"used_at"`
}

// GenerateRecoveryCodes 生成一组一次性恢复码。
//
// 返回明文，调用方负责只展示一次并把哈希入库。
func GenerateRecoveryCodes() ([]string, error) {
	return GenerateRecoveryCodesCount(RecoveryCodeCount)
}

// GenerateRecoveryCodesCount 生成指定数量的一次性恢复码。
//
// 数量必须大于 0；形态与 GenerateRecoveryCodes 一致（XXXX-XXXX）。
func GenerateRecoveryCodesCount(n int) ([]string, error) {
	if n <= 0 {
		return nil, errors.New("恢复码数量必须大于 0")
	}
	codes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		code, err := generateRecoveryCode()
		if err != nil {
			return nil, err
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// GenerateRecoveryCodesN 生成指定数量的一次性恢复码（GenerateRecoveryCodesCount 的别名）。
func GenerateRecoveryCodesN(n int) ([]string, error) {
	return GenerateRecoveryCodesCount(n)
}

// VerifyRecoveryCode 校验恢复码是否命中列表。
//
// 返回命中的下标与是否命中；已使用（UsedAt 非空）的码不算命中。
func VerifyRecoveryCode(list []RecoveryCode, code string) (int, bool) {
	want := HashRecoveryCode(code)
	for i, item := range list {
		if item.UsedAt != nil {
			// 已用过的码不再可用。
			continue
		}
		if item.CodeHash != "" && item.CodeHash == want {
			return i, true
		}
	}
	return -1, false
}

// generateRecoveryCode 生成单个恢复码，形如 XXXX-XXXX。
func generateRecoveryCode() (string, error) {
	total := recoveryCodeGroups * recoveryCodeGroupLen
	buf := make([]byte, total)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成恢复码失败：%w", err)
	}
	groups := make([]string, 0, recoveryCodeGroups)
	for g := 0; g < recoveryCodeGroups; g++ {
		var b strings.Builder
		for i := 0; i < recoveryCodeGroupLen; i++ {
			b.WriteByte(recoveryAlphabet[int(buf[g*recoveryCodeGroupLen+i])%len(recoveryAlphabet)])
		}
		groups = append(groups, b.String())
	}
	return strings.Join(groups, "-"), nil
}

// NormalizeRecoveryCode 规整用户输入的恢复码：
// 去掉空格与连字符并转大写，这样手抄时少写一个横杠也能用。
func NormalizeRecoveryCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(code)) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// HashRecoveryCode 计算恢复码的存储形式（SHA-256 十六进制）。
//
// 恢复码是低熵的（8 组 × 8 个字符），所以只存哈希、不存明文，
// 也因此**无法再次查看**旧恢复码——只能重新生成。
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}
