package auth

// 本文件实现一次性恢复码的生成、哈希与校验。
//
// 单用户模式下恢复码不再按用户区分：整份列表存在 system_settings 的
// auth.recovery_codes 键下（JSON 数组），库里只存哈希，明文只在生成时展示一次。

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"

	"github.com/diting/diting/internal/settings"
)

const (
	// RecoveryCodeCount 是每次生成/重新生成的恢复码数量。
	RecoveryCodeCount = 8
	// recoveryCodeAlphabet 是恢复码使用的字符集。
	//
	// 去掉了容易看错的 0/O、1/I/L，避免用户手抄时出错。
	recoveryCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	// recoveryCodeGroupSize 是恢复码每段的字符数。
	recoveryCodeGroupSize = 4
)

// RecoveryCode 是一条一次性恢复码的记录。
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
// 恢复码是低熵的，因此只存哈希、不存明文，也因此**无法再次查看**旧恢复码——
// 只能重新生成。哈希基于规整后的码，所以大小写与横杠的差异不影响匹配。
func HashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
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

// LoadRecoveryCodes 读取已生成的恢复码列表。
//
// 没有设置 auth.recovery_codes 时返回空列表，不返回错误。
func LoadRecoveryCodes(ctx context.Context, svc *settings.Service) ([]RecoveryCode, error) {
	if svc == nil {
		return nil, fmt.Errorf("未配置设置服务")
	}
	var list []RecoveryCode
	if _, err := svc.GetJSON(ctx, settings.KeyAuthRecoveryCodes, &list); err != nil {
		return nil, fmt.Errorf("读取恢复码失败：%w", err)
	}
	if list == nil {
		return []RecoveryCode{}, nil
	}
	return list, nil
}

// SaveRecoveryCodes 覆盖保存恢复码列表。
func SaveRecoveryCodes(ctx context.Context, svc *settings.Service, list []RecoveryCode) error {
	if svc == nil {
		return fmt.Errorf("未配置设置服务")
	}
	if list == nil {
		list = []RecoveryCode{}
	}
	if err := svc.Set(ctx, settings.KeyAuthRecoveryCodes, list, false); err != nil {
		return fmt.Errorf("写入恢复码失败：%w", err)
	}
	return nil
}
