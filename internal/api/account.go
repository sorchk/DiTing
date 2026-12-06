// 本文件封装「单用户账号状态」的读写。
//
// 单用户模式之后，users / user_passkeys / user_recovery_codes 三张表都不存在了，
// 账号相关的状态统一存放在 system_settings 这张通用 KV 表的 auth.* 键里：
//
//	auth.username              显示名（默认 "DiTing"）
//	auth.user_handle           用户句柄（16 字节随机数的 base64）
//	auth.password_hash         Argon2id 哈希
//	auth.password_updated_at   密码最近修改时间（RFC3339）
//	auth.must_change_password  是否必须改密
//	auth.failed_login_attempts 连续失败次数
//	auth.locked_until          锁定截止时间（RFC3339，空串=未锁定）
//	auth.last_login_at         最近登录时间（RFC3339）
//	auth.otp_enabled           是否启用动态口令
//	auth.otp_secret            动态口令密钥（密文信封）
//	auth.otp_confirmed_at      动态口令确认时间（RFC3339）
//	auth.passkeys              Passkey 列表（JSON 数组）
//	auth.recovery_codes        恢复码列表（JSON 数组）
//	auth.setup_token           初始化令牌
//
// 三态必须分得清：**未设置**是 JSON null；**已设置但为空**是空字符串。
// 「未设置」意味着该项还没写过（例如系统刚初始化）；「已设置但为空」意味着
// 显式写了一个空值（例如 auth.locked_until 写空串表示「当前没有锁定」）。
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// defaultUsername 是未设置显示名时的默认用户名。
const defaultUsername = "DiTing"

// errNoSettings 表示设置服务未注入。
var errNoSettings = errors.New("设置服务未注入")

// accountState 是账号状态的快照。
type accountState struct {
	// Username 是显示名。
	Username string
	// UserHandle 是用户句柄（base64）。
	UserHandle string
	// PasswordHash 是密码哈希；未配置时为空。
	PasswordHash string
	// PasswordConfigured 表示 auth.password_hash 已经写过（非 null）。
	PasswordConfigured bool
	// MustChangePassword 表示必须先改密才能使用其它接口。
	MustChangePassword bool
	// FailedLoginAttempts 是连续登录失败次数。
	FailedLoginAttempts int
	// LockedUntil 是锁定截止时间（RFC3339）；空串表示未锁定。
	LockedUntil string
	// LastLoginAt 是最近登录时间（RFC3339）；空串表示从未登录。
	LastLoginAt string
	// PasswordUpdatedAt 是密码最近修改时间（RFC3339）；空串表示未知。
	PasswordUpdatedAt string
	// OTPEnabled 表示已启用动态口令。
	OTPEnabled bool
	// OTPSecret 是动态口令密钥明文；未启用时为空。
	OTPSecret string
	// OTPConfirmedAt 是动态口令确认时间（RFC3339）。
	OTPConfirmedAt string
	// Passkeys 是已注册的 Passkey 列表。
	Passkeys []auth.PasskeyCredential
	// RecoveryCodes 是恢复码列表。
	RecoveryCodes []auth.RecoveryCode
	// SetupToken 是初始化令牌。
	SetupToken string
}

// loadAccountState 读取账号状态快照。
func (s *server) loadAccountState(ctx context.Context) (accountState, error) {
	svc := s.deps.Settings
	if svc == nil {
		return accountState{}, errNoSettings
	}

	state := accountState{Username: defaultUsername}

	// 显示名：未设置时回落默认名。
	if name, set, err := settingString(ctx, svc, settings.KeyAuthUsername); err != nil {
		return state, err
	} else if set && strings.TrimSpace(name) != "" {
		state.Username = name
	}

	if handle, _, err := settingString(ctx, svc, settings.KeyAuthUserHandle); err != nil {
		return state, err
	} else {
		state.UserHandle = handle
	}

	// 密码哈希：null = 未初始化；空串 = 已设置但为空（登录必然失败）。
	hash, hashSet, err := settingString(ctx, svc, settings.KeyAuthPasswordHash)
	if err != nil {
		return state, err
	}
	state.PasswordHash = hash
	state.PasswordConfigured = hashSet

	if updatedAt, _, err := settingString(ctx, svc, settings.KeyAuthPasswordUpdatedAt); err != nil {
		return state, err
	} else {
		state.PasswordUpdatedAt = updatedAt
	}

	if must, _, err := settingBool(ctx, svc, settings.KeyAuthMustChangePassword); err != nil {
		return state, err
	} else {
		state.MustChangePassword = must
	}

	if attempts, _, err := settingInt(ctx, svc, settings.KeyAuthFailedLoginAttempts); err != nil {
		return state, err
	} else {
		state.FailedLoginAttempts = attempts
	}

	if locked, _, err := settingString(ctx, svc, settings.KeyAuthLockedUntil); err != nil {
		return state, err
	} else {
		state.LockedUntil = locked
	}

	if last, _, err := settingString(ctx, svc, settings.KeyAuthLastLoginAt); err != nil {
		return state, err
	} else {
		state.LastLoginAt = last
	}

	if enabled, _, err := settingBool(ctx, svc, settings.KeyAuthOTPEnabled); err != nil {
		return state, err
	} else {
		state.OTPEnabled = enabled
	}

	// 动态口令密钥是敏感项：设置服务会自动解密。
	if secret, _, err := settingString(ctx, svc, settings.KeyAuthOTPSecret); err != nil {
		return state, err
	} else {
		state.OTPSecret = secret
	}

	if confirmed, _, err := settingString(ctx, svc, settings.KeyAuthOTPConfirmedAt); err != nil {
		return state, err
	} else {
		state.OTPConfirmedAt = confirmed
	}

	if token, _, err := settingString(ctx, svc, settings.KeySetupToken); err != nil {
		return state, err
	} else {
		state.SetupToken = token
	}

	passkeys, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		return state, err
	}
	state.Passkeys = passkeys

	var codes []auth.RecoveryCode
	if _, err := svc.GetJSON(ctx, settings.KeyAuthRecoveryCodes, &codes); err != nil {
		return state, err
	}
	state.RecoveryCodes = codes

	return state, nil
}

// settingValue 读取一项设置。第二个返回值表示键是否存在，值为 nil 表示未设置。
func settingValue(ctx context.Context, svc *settings.Service, key string) (any, bool, error) {
	return svc.Get(ctx, key)
}

// settingString 读取字符串型设置。
//
// 返回值：value 是字符串内容；set 为 false 表示键不存在或值为 JSON null（未设置）。
// 空字符串是「已设置但为空」，set 为 true。
func settingString(ctx context.Context, svc *settings.Service, key string) (value string, set bool, err error) {
	val, ok, err := settingValue(ctx, svc, key)
	if err != nil {
		return "", false, err
	}
	if !ok || val == nil {
		return "", false, nil
	}
	text, isString := val.(string)
	if !isString {
		return "", false, fmt.Errorf("设置 %s 的值不是字符串", key)
	}
	return text, true, nil
}

// settingBool 读取布尔型设置。
//
// 返回值：set 为 false 表示键不存在或值为 JSON null（未设置）。
func settingBool(ctx context.Context, svc *settings.Service, key string) (value bool, set bool, err error) {
	val, ok, err := settingValue(ctx, svc, key)
	if err != nil {
		return false, false, err
	}
	if !ok || val == nil {
		return false, false, nil
	}
	b, isBool := val.(bool)
	if !isBool {
		return false, false, fmt.Errorf("设置 %s 的值不是布尔值", key)
	}
	return b, true, nil
}

// settingInt 读取整数型设置。
//
// 返回值：set 为 false 表示键不存在或值为 JSON null（未设置）。
func settingInt(ctx context.Context, svc *settings.Service, key string) (value int, set bool, err error) {
	val, ok, err := settingValue(ctx, svc, key)
	if err != nil {
		return 0, false, err
	}
	if !ok || val == nil {
		return 0, false, nil
	}
	switch v := val.(type) {
	case float64:
		return int(v), true, nil
	case int:
		return v, true, nil
	case int64:
		return int(v), true, nil
	case json.Number:
		n, convErr := v.Int64()
		if convErr != nil {
			return 0, false, fmt.Errorf("设置 %s 的值不是整数", key)
		}
		return int(n), true, nil
	default:
		return 0, false, fmt.Errorf("设置 %s 的值不是整数", key)
	}
}

// writeSetting 写入一项设置。secret 为真时按敏感项加密存储。
func (s *server) writeSetting(ctx context.Context, key string, val any, secret bool) error {
	if s.deps.Settings == nil {
		return errNoSettings
	}
	return s.deps.Settings.Set(ctx, key, val, secret)
}

// writeSettingString 写入字符串型设置。
func (s *server) writeSettingString(ctx context.Context, key, value string) error {
	return s.writeSetting(ctx, key, value, false)
}

// writeSettingBool 写入布尔型设置。
func (s *server) writeSettingBool(ctx context.Context, key string, value bool) error {
	return s.writeSetting(ctx, key, value, false)
}

// writeSettingInt 写入整数型设置。
func (s *server) writeSettingInt(ctx context.Context, key string, value int) error {
	return s.writeSetting(ctx, key, value, false)
}

// nowRFC3339 返回当前时间的 RFC3339 字符串。
func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// nullableString 把空字符串转成 nil，其余原样返回。
//
// 用于 SQL 参数：空串与 NULL 在数据库里语义不同，接口层显式区分。
func nullableString(value string) *string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	return &trimmed
}
