package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/diting/diting/internal/settings"
)

// PasskeyCredential 是一把 Passkey（WebAuthn 凭据）。
//
// 单用户模式下不再有 user_passkeys 表：一把凭据直接存在
// system_settings 的 auth.passkeys（JSON 数组）里。
type PasskeyCredential struct {
	// ID 是凭据的本地标识（UUID 字符串）。
	ID string `json:"id"`
	// CredentialID 是 WebAuthn 的凭据 ID（base64url）。
	CredentialID string `json:"credential_id"`
	// UserHandle 是凭据绑定的用户句柄（base64）。
	UserHandle string `json:"user_handle"`
	// PublicKey 是 COSE 公钥的 base64 编码。
	PublicKey string `json:"public_key"`
	// Algorithm 是签名算法标识（-7 = ES256，-257 = RS256）。
	Algorithm int `json:"algorithm"`
	// AAGUID 是认证器 GUID。
	AAGUID string `json:"aaguid"`
	// SignCount 是认证器的签名计数（用于克隆检测）。
	SignCount int64 `json:"sign_count"`
	// Transports 是浏览器上报的传输方式（usb / nfc / ble / internal）。
	Transports []string `json:"transports"`
	// Name 是用户给凭据起的名字（如「MacBook 触控 ID」）。
	Name string `json:"name"`
	// CreatedAt 是注册时间（RFC3339）。
	CreatedAt string `json:"created_at"`
	// LastUsedAt 是最近一次使用时间（RFC3339）；从未用过为 nil。
	LastUsedAt *string `json:"last_used_at"`
}

// LoadPasskeys 读取全部已注册的 Passkey。
//
// 没有任何凭据时返回空切片（nil 切片，err 为 nil）。
func LoadPasskeys(ctx context.Context, svc *settings.Service) ([]PasskeyCredential, error) {
	if svc == nil {
		return nil, errors.New("未配置设置服务")
	}

	var list []PasskeyCredential
	ok, err := svc.GetJSON(ctx, settings.KeyAuthPasskeys, &list)
	if err != nil {
		return nil, fmt.Errorf("读取 Passkey 列表失败：%w", err)
	}
	if !ok || list == nil {
		return nil, nil
	}
	return list, nil
}

// SavePasskeys 覆盖保存全部 Passkey。
//
// 整个列表一次性写入：凭据数量很少（个位数），逐条增量更新反而容易写乱。
func SavePasskeys(ctx context.Context, svc *settings.Service, list []PasskeyCredential) error {
	if svc == nil {
		return errors.New("未配置设置服务")
	}
	if list == nil {
		// 空列表落成 [] 而不是 null，读回来时类型稳定。
		list = []PasskeyCredential{}
	}
	if err := svc.Set(ctx, settings.KeyAuthPasskeys, list, false); err != nil {
		return fmt.Errorf("保存 Passkey 列表失败：%w", err)
	}
	return nil
}

// CheckPasskeySignCount 判断签名计数是否正常增长。
//
// next 必须大于 prev 才算正常：计数不增甚至倒退，说明认证器可能被克隆，
// 此时应当拒绝该次登录并要求重新注册凭据。
func CheckPasskeySignCount(prev, next int64) bool {
	return next > prev
}
