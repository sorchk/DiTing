package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
)

// recoveryCodeAlphabet 是恢复码使用的字符集。
//
// 去掉了容易看错的 0/O、1/I/L，避免用户手抄时出错。
const recoveryCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// recoveryCodeGroupSize 是恢复码每段的字符数。
const recoveryCodeGroupSize = 4

// RecoveryCode 是一条一次性恢复码的记录。
//
// 单用户模式下恢复码不再按用户区分，整份列表存在 system_settings 的
// auth.recovery_codes 键下（JSON 数组）。库里只存哈希，明文只在生成时展示一次。
type RecoveryCode struct {
	// CodeHash 是恢复码的 SHA-256 十六进制哈希。
	CodeHash string `json:"code_hash"`
	// CreatedAt 是生成时间（RFC3339，UTC）。
	CreatedAt string `json:"created_at"`
	// UsedAt 是使用时间（RFC3339，UTC），未使用过为 nil。
	UsedAt *string `json:"used_at"`
}

// GenerateRecoveryCodes 生成 n 条一次性恢复码。
//
// 形状为 XXXX-XXXX，每条都取自 crypto/rand。
func GenerateRecoveryCodes(n int) ([]string, error) {
	if n <= 0 {
		return nil, fmt.Errorf("恢复码数量必须为正数，收到 %d", n)
	}
	codes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		code, err := randomRecoveryCode()
		if err != nil {
			return nil, err
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// randomRecoveryCode 生成一条随机恢复码。
func randomRecoveryCode() (string, error) {
	buf := make([]byte, recoveryCodeGroupSize*2)
	for i := 0; i < len(buf); i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(recoveryCodeAlphabet))))
		if err != nil {
			return "", fmt.Errorf("生成恢复码失败：%w", err)
		}
		buf[i] = recoveryCodeAlphabet[n.Int64()]
	}
	return string(buf[:recoveryCodeGroupSize]) + "-" + string(buf[recoveryCodeGroupSize:]), nil
}

// HashRecoveryCode 计算恢复码的 SHA-256 十六进制哈希。
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// VerifyRecoveryCode 在恢复码列表中查找 code。
//
// 返回命中条目的下标与是否命中；已使用过的恢复码不算命中。
func VerifyRecoveryCode(list []RecoveryCode, code string) (int, bool) {
	hash := HashRecoveryCode(code)
	for i, item := range list {
		if item.UsedAt != nil {
			// 已使用过的一次性码不再接受。
			continue
		}
		if hmac.Equal([]byte(item.CodeHash), []byte(hash)) {
			return i, true
		}
	}
	return 0, false
}
