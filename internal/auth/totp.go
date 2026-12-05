package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP 参数（RFC 6238 的默认口径，与主流验证器一致）。
const (
	// TOTPStep 是时间步长（秒）。
	TOTPStep = 30
	// TOTPDigits 是验证码位数。
	TOTPDigits = 6
	// TOTPSkew 是允许的时间偏差步数。
	//
	// 1 步 = 30 秒：覆盖客户端时钟漂移与用户输入延迟。
	// 太大等于把验证码的有效期拉长，削弱第二因子的强度。
	TOTPSkew = 1
	// TOTPSecretBytes 是密钥字节数（RFC 4226 建议 160 位）。
	TOTPSecretBytes = 20
)

// ErrInvalidTOTPSecret 表示 TOTP 密钥不合法（不是合法的 base32）。
var ErrInvalidTOTPSecret = errors.New("TOTP 密钥不合法")

// base32NoPad 是 TOTP 密钥的编码方式（RFC 4648，大写、无填充）。
var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret 生成一个新的 TOTP 密钥（base32，无填充）。
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, TOTPSecretBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成 TOTP 密钥失败：%w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// DecodeTOTPSecret 解析 base32 密钥。
func DecodeTOTPSecret(secret string) ([]byte, error) {
	clean := strings.ToUpper(strings.TrimSpace(secret))
	clean = strings.ReplaceAll(clean, " ", "")
	if clean == "" {
		return nil, ErrInvalidTOTPSecret
	}
	raw, err := base32NoPad.DecodeString(clean)
	if err != nil {
		return nil, ErrInvalidTOTPSecret
	}
	if len(raw) == 0 {
		return nil, ErrInvalidTOTPSecret
	}
	return raw, nil
}

// TOTPCode 计算给定时刻的 TOTP 验证码。
func TOTPCode(secret string, at time.Time) (string, error) {
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	return totpCodeForCounter(key, counterFor(at)), nil
}

// ValidateTOTP 校验验证码，允许 TOTPSkew 步以内的偏差。
//
// 返回值 ok 表示通过；err 只在密钥本身不合法时非空（此时一定不通过）。
func ValidateTOTP(secret, code string, at time.Time) (bool, error) {
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return false, err
	}
	want := NormalizeOTPCode(code)
	if want == "" {
		return false, nil
	}
	base := counterFor(at)
	for delta := -TOTPSkew; delta <= TOTPSkew; delta++ {
		if totpCodeForCounter(key, base+int64(delta)) == want {
			return true, nil
		}
	}
	return false, nil
}

// NormalizeOTPCode 规整用户输入的验证码：去掉空格与连字符，只留数字。
func NormalizeOTPCode(code string) string {
	var b strings.Builder
	for _, r := range code {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// counterFor 计算时刻对应的计数器。
func counterFor(at time.Time) int64 {
	return at.Unix() / TOTPStep
}

// totpCodeForCounter 按 RFC 4226 的动态截断算法计算验证码。
func totpCodeForCounter(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))

	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 |
		(uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 |
		(uint32(sum[offset+3]) & 0xff)

	mod := uint32(1)
	for i := 0; i < TOTPDigits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", TOTPDigits, value%mod)
}

// TOTPProvisioningURI 生成 otpauth:// 供验证器扫码导入。
//
// issuer 与 account 都做 URL 转义，避免含空格或中文时生成非法 URI。
func TOTPProvisioningURI(secret, issuer, account string) string {
	label := issuer
	if account != "" {
		label = issuer + ":" + account
	}
	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secret)))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	q.Set("period", fmt.Sprintf("%d", TOTPStep))
	return "otpauth://totp/" + url.PathEscape(label) + "?" + q.Encode()
}
