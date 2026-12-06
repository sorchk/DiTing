package auth

import (
	"context"
	"fmt"

	"github.com/diting/diting/internal/settings"
)

// PasskeyCredential 是一条已注册的 Passkey 凭据。
//
// 单用户模式下凭据不再按用户区分，整份列表存在 system_settings 的
// auth.passkeys 键下（JSON 数组）。
type PasskeyCredential struct {
	// ID 是凭据在库内的稳定标识（UUID 字符串）。
	ID string `json:"id"`
	// CredentialID 是 WebAuthn 的凭据 ID（base64url）。
	CredentialID string `json:"credential_id"`
	// UserHandle 是 WebAuthn 用户句柄（base64url），单用户模式恒定不变。
	UserHandle string `json:"user_handle"`
	// PublicKey 是 COSE 公钥（base64url）。
	PublicKey string `json:"public_key"`
	// Algorithm 是签名算法标识，如 -7（ES256）、-257（RS256）。
	Algorithm int `json:"algorithm"`
	// AAGUID 是认证器标识。
	AAGUID string `json:"aaguid"`
	// SignCount 是认证器的签名计数器，用于检测凭据克隆。
	SignCount int64 `json:"sign_count"`
	// Transports 是认证器支持的传输方式，如 internal、hybrid、usb。
	Transports []string `json:"transports"`
	// Name 是用户给凭据起的名字。
	Name string `json:"name"`
	// CreatedAt 是注册时间（RFC3339，UTC）。
	CreatedAt string `json:"created_at"`
	// LastUsedAt 是最近一次使用时间（RFC3339，UTC），未使用过为 nil。
	LastUsedAt *string `json:"last_used_at"`
	// BackupEligible 表示该凭据可被备份/同步（WebAuthn 的 BE 标志）。
	//
	// 登录校验时服务端会拿它和认证器回报的 BE 标志比对，不一致直接判失败，
	// 因此必须持久化。
	BackupEligible bool `json:"backup_eligible"`
	// BackupState 表示该凭据当前已被备份/同步（WebAuthn 的 BS 标志）。
	BackupState bool `json:"backup_state"`
	// UserVerified 表示注册时是否做过用户验证（WebAuthn 的 UV 标志）。
	UserVerified bool `json:"user_verified"`
}

// LoadPasskeys 读取已注册的 Passkey 凭据。
//
// 没有设置 auth.passkeys 时返回空列表，不返回错误。
func LoadPasskeys(ctx context.Context, svc *settings.Service) ([]PasskeyCredential, error) {
	if svc == nil {
		return nil, fmt.Errorf("未配置设置服务")
	}
	var list []PasskeyCredential
	if _, err := svc.GetJSON(ctx, settings.KeyAuthPasskeys, &list); err != nil {
		return nil, fmt.Errorf("读取 Passkey 凭据失败：%w", err)
	}
	if list == nil {
		return []PasskeyCredential{}, nil
	}
	return list, nil
}

// SavePasskeys 覆盖保存 Passkey 凭据列表。
func SavePasskeys(ctx context.Context, svc *settings.Service, list []PasskeyCredential) error {
	if svc == nil {
		return fmt.Errorf("未配置设置服务")
	}
	if list == nil {
		list = []PasskeyCredential{}
	}
	if err := svc.Set(ctx, settings.KeyAuthPasskeys, list, false); err != nil {
		return fmt.Errorf("写入 Passkey 凭据失败：%w", err)
	}
	return nil
}

// CheckPasskeySignCount 判断新的签名计数器是否可信。
//
// WebAuthn 的 sign_count 只增不减：新的值大于旧值是正常递增，
// 不大于旧值说明认证器可能被克隆，返回 false。
func CheckPasskeySignCount(prev, next int64) bool {
	return next > prev
}
