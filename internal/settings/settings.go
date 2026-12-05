// Package settings 提供系统设置的读写能力。
//
// 设计要点（对应设计文档 §6.8）：
//   - 设置项存放在 system_settings 表，value 为 JSONB；
//   - 敏感项（is_secret）用 AES-GCM 加密后入库，密钥复用 OTP_ENCRYPTION_KEY；
//   - 读取带 30s 进程内缓存，写入后立即失效；
//   - 对外只回显 secret 是否已配置与末尾若干位提示，绝不回显明文。
package settings

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 设置项 key。取值与设计文档 §6.8 的清单一致。
const (
	KeyEmbeddingBaseURL = "embedding.base_url"
	KeyEmbeddingAPIKey  = "embedding.api_key"
	KeyEmbeddingModel   = "embedding.model"
	KeyEmbeddingDim     = "embedding.dim"
	KeyEmbeddingTimeout = "embedding.timeout"

	KeyRerankBaseURL = "rerank.base_url"
	KeyRerankAPIKey  = "rerank.api_key"
	KeyRerankModel   = "rerank.model"
	KeyRerankTimeout = "rerank.timeout"

	KeyAIProxy = "ai.proxy"

	KeyETLSyncInterval     = "etl.sync_interval"
	KeyETLUserAgent        = "etl.user_agent"
	KeyETLProxy            = "etl.proxy"
	KeyETLAVDEnabled       = "etl.avd_enabled"
	KeyETLAVDCrawlInterval = "etl.avd_crawl_interval"

	// KeySetupToken 是初始化令牌（bootstrap token）的存储键。
	//
	// 设计文档 §7:518：SETUP_TOKEN 显式配置时优先用环境变量；
	// 未配置时可用 `diting setup-token --generate` 生成并存到这张表。
	KeySetupToken = "auth.setup_token"
)

// cacheTTL 是进程内缓存的有效期。
const cacheTTL = 30 * time.Second

// secretHintLen 是敏感值提示保留的末尾字符数。
const secretHintLen = 4

// ErrInvalidEncKey 表示加密密钥长度不合法。
var ErrInvalidEncKey = errors.New("设置服务加密密钥必须是 32 字节")

// cachedValue 是一条设置项的缓存。
type cachedValue struct {
	value     any
	secret    bool
	expiresAt time.Time
}

// Service 是设置服务。
type Service struct {
	pool   *pgxpool.Pool
	encKey []byte

	mu    sync.RWMutex
	cache map[string]cachedValue
}

// New 构造设置服务。encKey 用于加密敏感项，长度必须为 32 字节。
func New(pool *pgxpool.Pool, encKey []byte) *Service {
	key := make([]byte, len(encKey))
	copy(key, encKey)
	return &Service{
		pool:   pool,
		encKey: key,
		cache:  make(map[string]cachedValue),
	}
}

// encPayload 是敏感项在库中的存储格式。
type encPayload struct {
	Enc  bool   `json:"enc"`
	Data string `json:"data"`
}

// Get 读取一项设置。第二个返回值表示该项是否存在。
// 敏感项返回解密后的明文（调用方负责不外泄）。
func (s *Service) Get(ctx context.Context, key string) (any, bool, error) {
	if v, ok := s.cached(key); ok {
		return v.value, true, nil
	}

	var raw []byte
	var isSecret bool
	err := s.pool.QueryRow(ctx,
		`SELECT value, is_secret FROM system_settings WHERE key = $1`, key).
		Scan(&raw, &isSecret)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("读取设置 %s 失败：%w", key, err)
	}

	val, err := s.decode(raw, isSecret)
	if err != nil {
		return nil, false, err
	}
	s.store(key, val, isSecret)
	return val, true, nil
}

// Set 写入一项设置。secret 为真时按敏感项加密存储。
func (s *Service) Set(ctx context.Context, key string, val any, secret bool, by *uuid.UUID) error {
	var raw []byte
	var err error
	if secret {
		text, ok := val.(string)
		if !ok {
			text = fmt.Sprintf("%v", val)
		}
		raw, err = s.encrypt(text)
	} else {
		raw, err = json.Marshal(val)
	}
	if err != nil {
		return err
	}

	var updatedBy *uuid.UUID
	if by != nil {
		updatedBy = by
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO system_settings (key, value, is_secret, updated_by, updated_at)
		 VALUES ($1,$2,$3,$4,NOW())
		 ON CONFLICT (key) DO UPDATE
		   SET value = EXCLUDED.value,
		       is_secret = EXCLUDED.is_secret,
		       updated_by = EXCLUDED.updated_by,
		       updated_at = NOW()`,
		key, raw, secret, updatedBy)
	if err != nil {
		return fmt.Errorf("写入设置 %s 失败：%w", key, err)
	}
	s.Invalidate()
	return nil
}

// All 返回全部设置。敏感项只回显是否已配置与末尾提示，不回显明文。
func (s *Service) All(ctx context.Context) (map[string]any, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT key, value, is_secret FROM system_settings ORDER BY key`)
	if err != nil {
		return nil, fmt.Errorf("读取设置列表失败：%w", err)
	}
	defer rows.Close()

	out := make(map[string]any)
	for rows.Next() {
		var key string
		var raw []byte
		var isSecret bool
		if err := rows.Scan(&key, &raw, &isSecret); err != nil {
			return nil, fmt.Errorf("读取设置列表失败：%w", err)
		}
		if isSecret {
			val, err := s.decode(raw, true)
			if err != nil {
				return nil, err
			}
			out[key] = map[string]any{
				"configured": true,
				"hint":       secretHint(val),
			}
			continue
		}
		val, err := s.decode(raw, false)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取设置列表失败：%w", err)
	}
	return out, nil
}

// Invalidate 清空缓存，下次读取时回库。
func (s *Service) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache = make(map[string]cachedValue)
}

// Delete 删除一项设置，使该项回到「环境变量默认值」口径。
//
// 项不存在时不算错误（幂等）：界面上「清除」就是删掉库里的那一条。
func (s *Service) Delete(ctx context.Context, key string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM system_settings WHERE key = $1`, key)
	if err != nil {
		return fmt.Errorf("删除设置 %s 失败：%w", key, err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	s.Invalidate()
	return nil
}

// Effective 返回生效值：优先取库中设置，没有设置时回落到环境变量默认值。
func (s *Service) Effective(ctx context.Context, key string, envDefault string) (string, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return "", err
	}
	if !ok || val == nil {
		return envDefault, nil
	}
	switch v := val.(type) {
	case string:
		if v == "" {
			return envDefault, nil
		}
		return v, nil
	case float64:
		return fmt.Sprintf("%v", v), nil
	case bool:
		return fmt.Sprintf("%t", v), nil
	default:
		return envDefault, nil
	}
}

// cached 读取缓存。
func (s *Service) cached(key string) (cachedValue, bool) {
	s.mu.RLock()
	v, ok := s.cache[key]
	s.mu.RUnlock()
	if !ok {
		return cachedValue{}, false
	}
	if time.Now().After(v.expiresAt) {
		return cachedValue{}, false
	}
	return v, true
}

// store 写入缓存。
func (s *Service) store(key string, val any, secret bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cache[key] = cachedValue{value: val, secret: secret, expiresAt: time.Now().Add(cacheTTL)}
}

// decode 按是否敏感还原存储值。
func (s *Service) decode(raw []byte, isSecret bool) (any, error) {
	if !isSecret {
		var val any
		if err := json.Unmarshal(raw, &val); err != nil {
			return nil, fmt.Errorf("解析设置值失败：%w", err)
		}
		return val, nil
	}
	var payload encPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("解析密文设置失败：%w", err)
	}
	text, err := s.decrypt(payload.Data)
	if err != nil {
		return nil, err
	}
	return text, nil
}

// encrypt 用 AES-GCM 加密明文，返回密文 JSON。
func (s *Service) encrypt(plain string) ([]byte, error) {
	gcm, err := s.gcm()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("生成随机数失败：%w", err)
	}
	sealed := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return json.Marshal(encPayload{
		Enc:  true,
		Data: base64.StdEncoding.EncodeToString(sealed),
	})
}

// decrypt 解密密文。
func (s *Service) decrypt(encoded string) (string, error) {
	gcm, err := s.gcm()
	if err != nil {
		return "", err
	}
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("解码密文失败：%w", err)
	}
	if len(sealed) < gcm.NonceSize() {
		return "", errors.New("密文长度不合法")
	}
	nonce, body := sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, body, nil)
	if err != nil {
		return "", fmt.Errorf("解密设置失败：%w", err)
	}
	return string(plain), nil
}

// gcm 构造 AES-GCM。
func (s *Service) gcm() (cipher.AEAD, error) {
	if len(s.encKey) != 32 {
		return nil, ErrInvalidEncKey
	}
	block, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, fmt.Errorf("构造加密器失败：%w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("构造加密器失败：%w", err)
	}
	return gcm, nil
}

// secretHint 生成敏感值的末尾提示。
func secretHint(val any) string {
	text, ok := val.(string)
	if !ok || text == "" {
		return ""
	}
	if len(text) <= secretHintLen {
		return "…" + text
	}
	return "…" + text[len(text)-secretHintLen:]
}

// EncryptSecret 用设置服务的密钥加密明文，返回可直接入库的字节。
//
// 信封格式与敏感设置项一致（{"enc":true,"data":"base64(nonce‖ciphertext)"}），
// 供 TOTP 密钥这类「不入设置表、但要加密落库」的字段复用同一套密钥管理。
func (s *Service) EncryptSecret(plain string) ([]byte, error) {
	return s.encrypt(plain)
}

// DecryptSecret 解密 EncryptSecret 的产物。
func (s *Service) DecryptSecret(raw []byte) (string, error) {
	var payload encPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return "", fmt.Errorf("解析密文失败：%w", err)
	}
	if !payload.Enc {
		return "", errors.New("密文格式不正确")
	}
	return s.decrypt(payload.Data)
}
