// Package settings 提供系统设置的读写能力。
//
// 设计要点（对应设计文档 §6.8）：
//   - 设置项存放在 system_settings 表，value 为 JSONB；
//   - 敏感项（is_secret）用 AES-GCM 加密后入库，密钥复用 OTP_ENCRYPTION_KEY；
//   - 读取带 30s 进程内缓存，写入后立即失效；
//   - 对外只回显 secret 是否已配置与末尾若干位提示，绝不回显明文；
//   - 键位元数据（名称、类型、分组、说明、默认值、排序）由 catalog.go 声明，
//     库里只存元数据与值，EnsureCatalog 在服务启动时把两者对齐。
//
// 单用户模式下，认证状态（显示名、密码哈希、锁定时间、TOTP 密钥、
// Passkey、恢复码）同样存放在这张表里，键名见 auth 组。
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
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 键名常量与元数据统一放在 catalog.go，这里不再重复声明。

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
//
// 「未设置」用 JSON null 表达：键存在但值是 JSON null 时返回 (nil, true, nil)，
// 键不存在时返回 (nil, false, nil)。敏感项返回解密后的明文（调用方负责不外泄）。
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

	// 值是 JSON null 表示「未设置」。敏感项此时没有密文，不能解密
	// （会报「密文长度不合法」），直接按未设置返回。
	if isJSONNull(raw) {
		s.store(key, nil, isSecret)
		return nil, true, nil
	}

	val, err := s.decode(raw, isSecret)
	if err != nil {
		return nil, false, err
	}
	s.store(key, val, isSecret)
	return val, true, nil
}

// GetString 读取字符串类型的设置。第二个返回值表示该键是否存在。
//
// 键不存在时返回 ("", false, nil)。键存在但值是 JSON null（未设置）时返回
// ("", true, nil)：值是零值，存在性仍是 true，与 Get 的语义一致。
func (s *Service) GetString(ctx context.Context, key string) (string, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, nil
	}
	if val == nil {
		return "", true, nil
	}
	text, isString := val.(string)
	if !isString {
		return "", true, fmt.Errorf("设置 %s 不是字符串类型", key)
	}
	return text, true, nil
}

// GetBool 读取布尔类型的设置。第二个返回值表示该键是否存在。
//
// 键不存在时返回 (false, false, nil)。键存在但值是 JSON null（未设置）时返回
// (false, true, nil)：值是零值，存在性仍是 true，与 Get 的语义一致。
func (s *Service) GetBool(ctx context.Context, key string) (bool, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return false, false, err
	}
	if !ok {
		return false, false, nil
	}
	if val == nil {
		return false, true, nil
	}
	flag, isBool := val.(bool)
	if !isBool {
		return false, true, fmt.Errorf("设置 %s 不是布尔类型", key)
	}
	return flag, true, nil
}

// GetInt 读取整数类型的设置。第二个返回值表示该键是否存在。
//
// 键不存在时返回 (0, false, nil)。键存在但值是 JSON null（未设置）时返回
// (0, true, nil)：值是零值，存在性仍是 true，与 Get 的语义一致。
func (s *Service) GetInt(ctx context.Context, key string) (int, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return 0, false, err
	}
	if !ok {
		return 0, false, nil
	}
	if val == nil {
		return 0, true, nil
	}
	num, isNumber := val.(float64)
	if !isNumber {
		return 0, true, fmt.Errorf("设置 %s 不是数字类型", key)
	}
	return int(num), true, nil
}

// GetJSON 读取 JSON 类型的设置并反序列化到 into。
//
// 第二个返回值表示该键是否存在：键不存在时返回 (false, nil)，此时 into 不会被改动。
// 键存在但值是 JSON null（未设置）时返回 (true, nil)，into 也不会被改动。
func (s *Service) GetJSON(ctx context.Context, key string, into any) (bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return false, err
	}
	if !ok || val == nil {
		return ok, nil
	}
	raw, err := json.Marshal(val)
	if err != nil {
		return false, fmt.Errorf("序列化设置 %s 失败：%w", key, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return false, fmt.Errorf("解析设置 %s 失败：%w", key, err)
	}
	return true, nil
}

// Set 写入一项设置。secret 为真时按敏感项加密存储。
//
// val 为 nil 表示「未设置」：一律写 JSON null，不做加密（没有明文可加密，
// 也不能把 nil 变成 "<nil>" 这样的密文）。
//
// 元数据列取自 catalog：命中 catalog 的键用 catalog 里的名称、类型、分组等；
// 未命中的键按 key 的前缀推断分组，按值的 JSON 类型推断 value_type。
func (s *Service) Set(ctx context.Context, key string, val any, secret bool) error {
	var raw []byte
	var err error
	switch {
	case val == nil:
		// 未设置：写 JSON null（value 列 NOT NULL，null 表示没有值）。
		raw = []byte("null")
	case secret:
		text, ok := val.(string)
		if !ok {
			text = fmt.Sprintf("%v", val)
		}
		raw, err = s.encrypt(text)
	default:
		raw, err = json.Marshal(val)
	}
	if err != nil {
		return err
	}

	meta := metaFor(key, val, secret)
	_, err = s.pool.Exec(ctx,
		`INSERT INTO system_settings (key, name, value, value_type, description, group_name, is_secret, is_readonly, sort_order, updated_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,NOW())
		 ON CONFLICT (key) DO UPDATE
		   SET value = EXCLUDED.value,
		       is_secret = EXCLUDED.is_secret,
		       updated_at = NOW()`,
		key, meta.Label, raw, meta.ValueType, meta.Description, meta.Group,
		secret, meta.ReadOnly, meta.SortOrder)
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
			// 敏感项没设置时没有密文，跳过解密（会报「密文长度不合法」）。
			if isJSONNull(raw) {
				out[key] = map[string]any{
					"configured": false,
					"hint":       "",
				}
				continue
			}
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

// Items 返回全部（或指定分组的）设置项，含元数据与当前值。
//
// group 非空时只返回该分组。敏感项的 Value 被置为空串，改用 Configured
// 与 Hint 表达；值是 JSON null 的敏感项不尝试解密（没有密文可解），
// Configured 为 false、Hint 为空。
//
// 名称、界面类型、说明、只读标记、排序与默认值取自 catalog；
// 值、是否已配置、提示与最后更新时间取自库里。
func (s *Service) Items(ctx context.Context, group string) ([]Item, error) {
	query := `SELECT key, value, value_type, is_secret, is_readonly, sort_order, updated_at
	          FROM system_settings`
	args := []any{}
	if group != "" {
		query += ` WHERE group_name = $1`
		args = append(args, group)
	}
	query += ` ORDER BY group_name, sort_order, key`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取设置列表失败：%w", err)
	}
	defer rows.Close()

	items := []Item{}
	for rows.Next() {
		var key string
		var raw []byte
		var valueType string
		var isSecret bool
		var isReadonly bool
		var sortOrder int
		var updatedAt time.Time
		if err := rows.Scan(&key, &raw, &valueType, &isSecret, &isReadonly,
			&sortOrder, &updatedAt); err != nil {
			return nil, fmt.Errorf("读取设置列表失败：%w", err)
		}

		it := metaFor(key, nil, isSecret)
		it.ValueType = valueType
		it.IsSecret = isSecret
		it.ReadOnly = isReadonly
		it.SortOrder = sortOrder
		it.UpdatedAt = updatedAt

		// 值是 JSON null 表示「未设置」。
		isNull := isJSONNull(raw)
		it.Configured = !isNull
		if isSecret {
			// 敏感项且未设置：不能解密（没有密文），直接给空值与空提示。
			if isNull {
				it.Value = ""
				it.Hint = ""
				items = append(items, it)
				continue
			}
			val, err := s.decode(raw, true)
			if err != nil {
				return nil, err
			}
			it.Value = ""
			it.Hint = secretHint(val)
			items = append(items, it)
			continue
		}

		if !isNull {
			val, err := s.decode(raw, false)
			if err != nil {
				return nil, err
			}
			it.Value = val
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取设置列表失败：%w", err)
	}
	return items, nil
}

// Delete 删除一项设置，使该项回到「环境变量默认值」口径。
//
// 项不存在时不算错误（幂等）：界面上「清除」就是删掉库里的那一条。
func (s *Service) Delete(ctx context.Context, key string) error {
	if _, err := s.pool.Exec(ctx,
		`DELETE FROM system_settings WHERE key = $1`, key); err != nil {
		return fmt.Errorf("删除设置 %s 失败：%w", key, err)
	}
	s.Invalidate()
	return nil
}

// EnsureCatalog 把 catalog 里的键位元数据播种进库里。
//
// 冲突时只更新元数据列：绝不更新 value（避免覆盖已写入的真实值），
// 也不更新 is_secret（避免把已加密的旧值当成明文，或反之）。
// value 一律写 JSON null，表示「未设置」。
//
// auth 组的内部项（密码哈希、TOTP 密钥、Passkey 等）也在这里播种，
// 但它们不出现在设置页目录里。
func (s *Service) EnsureCatalog(ctx context.Context) error {
	for _, item := range allCatalogItems() {
		var defRaw json.RawMessage
		if item.DefaultValue != nil {
			encoded, err := json.Marshal(item.DefaultValue)
			if err != nil {
				return fmt.Errorf("序列化设置 %s 的默认值失败：%w", item.Key, err)
			}
			defRaw = encoded
		}
		if _, err := s.pool.Exec(ctx,
			`INSERT INTO system_settings (key, name, value, value_type, default_value,
			                              description, group_name, is_secret, is_readonly, sort_order)
			 VALUES ($1,$2,'null'::jsonb,$3,$4,$5,$6,$7,$8,$9)
			 ON CONFLICT (key) DO UPDATE
			   SET name = EXCLUDED.name,
			       value_type = EXCLUDED.value_type,
			       default_value = EXCLUDED.default_value,
			       description = EXCLUDED.description,
			       group_name = EXCLUDED.group_name,
			       is_readonly = EXCLUDED.is_readonly,
			       sort_order = EXCLUDED.sort_order`,
			item.Key, item.Label, item.ValueType, defRaw, item.Description, item.Group,
			item.IsSecret, item.ReadOnly, item.SortOrder); err != nil {
			return fmt.Errorf("初始化设置 %s 的元数据失败：%w", item.Key, err)
		}
	}
	return nil
}

// Effective 返回生效值：优先取库中设置，其次取 catalog 里的默认值，
// 最后回落到环境变量默认值。
func (s *Service) Effective(ctx context.Context, key string, envDefault string) (string, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return "", err
	}
	if !ok || val == nil {
		return s.defaultValue(key, envDefault)
	}
	switch v := val.(type) {
	case string:
		if v == "" {
			return s.defaultValue(key, envDefault)
		}
		return v, nil
	case float64:
		return fmt.Sprintf("%v", v), nil
	case bool:
		return fmt.Sprintf("%t", v), nil
	default:
		return s.defaultValue(key, envDefault)
	}
}

// defaultValue 取 catalog 里声明的默认值，没有则回落环境变量默认值。
func (s *Service) defaultValue(key string, envDefault string) (string, error) {
	meta, ok := CatalogItem(key)
	if !ok || meta.DefaultValue == nil {
		return envDefault, nil
	}
	switch v := meta.DefaultValue.(type) {
	case string:
		return v, nil
	case float64:
		return fmt.Sprintf("%v", v), nil
	case bool:
		return fmt.Sprintf("%t", v), nil
	default:
		return envDefault, nil
	}
}

// metaFor 取写入与展示时使用的元数据：命中 catalog 的用 catalog 的，
// 未命中的按 key 的前缀与值的 JSON 类型推断。
func metaFor(key string, val any, secret bool) Item {
	if meta, ok := CatalogItem(key); ok {
		return meta
	}
	valueType := ValueTypeJSON
	if val != nil {
		valueType = valueTypeOfValue(val)
	} else if secret {
		valueType = ValueTypeString
	}
	return Item{
		Key:       key,
		Label:     key,
		ValueType: valueType,
		Group:     groupOf(key),
		IsSecret:  secret,
	}
}

// groupOf 按 key 的前缀段推断分组（如 embedding.api_key → embedding）。
func groupOf(key string) string {
	for i := 0; i < len(key); i++ {
		if key[i] == '.' {
			return key[:i]
		}
	}
	return "system"
}

// valueTypeOfValue 按值的 JSON 类型推断 value_type。
func valueTypeOfValue(val any) string {
	switch val.(type) {
	case string:
		return ValueTypeString
	case bool:
		return ValueTypeBool
	case float64, float32, int, int32, int64, uint, uint32, uint64, json.Number:
		return ValueTypeNumber
	default:
		return ValueTypeJSON
	}
}

// isJSONNull 判断 JSONB 原始字节是不是 JSON null。
func isJSONNull(raw []byte) bool {
	trimmed := strings.TrimSpace(string(raw))
	return trimmed == "" || trimmed == "null"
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
