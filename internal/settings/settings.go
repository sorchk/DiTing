// Package settings 提供系统设置的读写能力。
//
// 设计要点（对应设计文档 §6.8）：
//   - 设置项存放在 system_settings 表，value 为 JSONB；
//   - 敏感项（is_secret）用 AES-GCM 加密后入库，密钥复用 OTP_ENCRYPTION_KEY；
//   - 读取带 30s 进程内缓存，写入后立即失效；
//   - 对外只回显 secret 是否已配置与末尾若干位提示，绝不回显明文。
//
// 单用户模式之后，认证信息与各类设置项统一存放在 system_settings 这张 KV 表里，
// 键位元数据（名称、类型、分组、默认值、只读、排序）由 catalog.go 的 Catalog
// 唯一描述，启动时由 Service.EnsureCatalog 同步进库。
package settings

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 设置项 key 常量见 catalog.go（键位元数据的唯一来源）。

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
// 敏感项返回解密后的明文（调用方负责不外泄）。
// 值为 JSON null 时返回 (nil, true, nil)：键存在但尚未设置。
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

// GetString 读取一项字符串设置。第二个返回值表示该键是否存在。
//
// 三种状态要分得清：
//   - 键不存在 → ("", false, nil)
//   - 键存在但值是 JSON null（未设置）→ ("", true, nil)
//   - 键存在且值是空字符串 → ("", true, nil)
func (s *Service) GetString(ctx context.Context, key string) (string, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return "", false, err
	}
	if !ok || val == nil {
		return "", ok, nil
	}
	text, isString := val.(string)
	if !isString {
		return "", false, fmt.Errorf("设置 %s 的值不是字符串", key)
	}
	return text, true, nil
}

// GetBool 读取一项布尔设置。第二个返回值表示该键是否存在。
//
// 键存在但值为 JSON null 时返回 (false, true, nil)：存在但未设置。
func (s *Service) GetBool(ctx context.Context, key string) (bool, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return false, false, err
	}
	if !ok || val == nil {
		return false, ok, nil
	}
	b, isBool := val.(bool)
	if !isBool {
		return false, false, fmt.Errorf("设置 %s 的值不是布尔值", key)
	}
	return b, true, nil
}

// GetInt 读取一项整数设置。第二个返回值表示该键是否存在。
//
// 键存在但值为 JSON null 时返回 (0, true, nil)：存在但未设置。
// 值是字符串等非数字类型时返回错误。
func (s *Service) GetInt(ctx context.Context, key string) (int, bool, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return 0, false, err
	}
	if !ok || val == nil {
		return 0, ok, nil
	}
	switch v := val.(type) {
	case float64:
		return int(v), true, nil
	case float32:
		return int(v), true, nil
	case int:
		return v, true, nil
	case int32:
		return int(v), true, nil
	case int64:
		return int(v), true, nil
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false, fmt.Errorf("设置 %s 的值不是整数：%w", key, err)
		}
		return int(n), true, nil
	default:
		return 0, false, fmt.Errorf("设置 %s 的值不是整数", key)
	}
}

// GetJSON 读取一项 JSON 设置并解析进 into。返回 false 表示键不存在或尚未设置。
//
// 键不存在时不会改动 into。
func (s *Service) GetJSON(ctx context.Context, key string, into any) (bool, error) {
	if into == nil {
		return false, errors.New("GetJSON 需要非空的目标变量")
	}
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return false, err
	}
	if !ok || val == nil {
		return false, nil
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
// 新键入库时会同时写入目录里的元数据（名称、类型、分组、默认值、只读、排序）；
// 已存在的键只更新值与敏感标记，不覆盖元数据。
func (s *Service) Set(ctx context.Context, key string, val any, secret bool) error {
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

	meta, ok := Catalog[key]
	if !ok {
		meta = Meta{
			Name:      key,
			ValueType: inferValueType(val),
			Group:     groupOfKey(key),
		}
	}
	_, err = s.pool.Exec(ctx,
		`INSERT INTO system_settings
		   (key, name, value, value_type, default_value, description, group_name, is_secret, is_readonly, sort_order)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		 ON CONFLICT (key) DO UPDATE
		   SET value = EXCLUDED.value,
		       is_secret = EXCLUDED.is_secret,
		       updated_at = NOW()`,
		key, meta.Name, raw, meta.ValueType, defaultValueJSON(meta.DefaultValue),
		meta.Description, meta.Group, secret, meta.IsReadonly, meta.SortOrder)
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

// Delete 删除一项设置，使该项回到「默认值 / 环境变量默认值」口径。
//
// 项不存在时不算错误（幂等）：界面上「清除」就是删掉库里的那一条。
func (s *Service) Delete(ctx context.Context, key string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM system_settings WHERE key = $1`, key); err != nil {
		return fmt.Errorf("删除设置 %s 失败：%w", key, err)
	}
	s.Invalidate()
	return nil
}

// Items 返回设置项列表（值 + 元数据）。group 非空时只返回该分组的项。
//
// 敏感项的 Value 一律置空，只给出 Configured 与 Hint，绝不回显明文。
func (s *Service) Items(ctx context.Context, group string) ([]Item, error) {
	query := `SELECT key, name, value, value_type, COALESCE(default_value, 'null'::jsonb),
	                     COALESCE(description, ''), group_name, is_secret, is_readonly, sort_order, updated_at
	                FROM system_settings`
	args := []any{}
	if group != "" {
		query += ` WHERE group_name = $1`
		args = append(args, group)
	}
	query += ` ORDER BY group_name, sort_order, key`

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取设置项失败：%w", err)
	}
	defer rows.Close()

	items := make([]Item, 0)
	for rows.Next() {
		var (
			key         string
			name        string
			raw         []byte
			valueType   string
			defaultRaw  []byte
			description string
			groupName   string
			isSecret    bool
			isReadonly  bool
			sortOrder   int
			updatedAt   time.Time
		)
		if err := rows.Scan(&key, &name, &raw, &valueType, &defaultRaw, &description,
			&groupName, &isSecret, &isReadonly, &sortOrder, &updatedAt); err != nil {
			return nil, fmt.Errorf("读取设置项失败：%w", err)
		}

		item := Item{
			Key:         key,
			Name:        name,
			ValueType:   valueType,
			Description: description,
			Group:       groupName,
			IsSecret:    isSecret,
			IsReadonly:  isReadonly,
			SortOrder:   sortOrder,
			UpdatedAt:   updatedAt,
		}
		if len(defaultRaw) > 0 {
			var def any
			if err := json.Unmarshal(defaultRaw, &def); err == nil {
				item.DefaultValue = def
			}
		}
		// 目录里有该键时，用目录补齐库里缺失的元数据（例如旧数据行没有 name）。
		if meta, ok := Catalog[key]; ok {
			if item.Name == "" {
				item.Name = meta.Name
			}
			if item.ValueType == "" {
				item.ValueType = meta.ValueType
			}
			if item.Description == "" {
				item.Description = meta.Description
			}
			if item.Group == "" {
				item.Group = meta.Group
			}
			if item.DefaultValue == nil {
				item.DefaultValue = meta.DefaultValue
			}
			item.IsReadonly = item.IsReadonly || meta.IsReadonly
		}

		val, err := s.decode(raw, isSecret)
		if err != nil {
			return nil, err
		}
		item.Configured = val != nil
		if isSecret {
			item.Value = ""
			item.Hint = secretHint(val)
		} else {
			item.Value = val
		}

		// 兼容旧版目录接口的字段。
		item.Label = item.Name
		item.Type = legacyType(item.ValueType, item.IsSecret)
		item.ReadOnly = item.IsReadonly
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取设置项失败：%w", err)
	}
	return items, nil
}

// EnsureCatalog 把目录里的键位元数据同步进 system_settings。
//
// 只写元数据列（name/value_type/default_value/description/group_name/
// is_readonly/sort_order），**不覆盖已有的值，也不覆盖 is_secret**：
// 否则会把已加密的旧值当成明文、或反之。新键的值统一写成 JSON null（未设置）。
func (s *Service) EnsureCatalog(ctx context.Context) error {
	for key, meta := range Catalog {
		_, err := s.pool.Exec(ctx,
			`INSERT INTO system_settings
			   (key, name, value, value_type, default_value, description, group_name, is_secret, is_readonly, sort_order)
			 VALUES ($1,$2,'null'::jsonb,$3,$4,$5,$6,$7,$8,$9)
			 ON CONFLICT (key) DO UPDATE
			   SET name = EXCLUDED.name,
			       value_type = EXCLUDED.value_type,
			       default_value = EXCLUDED.default_value,
			       description = EXCLUDED.description,
			       group_name = EXCLUDED.group_name,
			       is_readonly = EXCLUDED.is_readonly,
			       sort_order = EXCLUDED.sort_order`,
			key, meta.Name, meta.ValueType, defaultValueJSON(meta.DefaultValue),
			meta.Description, meta.Group, meta.IsSecret, meta.IsReadonly, meta.SortOrder)
		if err != nil {
			return fmt.Errorf("同步设置目录 %s 失败：%w", key, err)
		}
	}
	s.Invalidate()
	return nil
}

// Effective 返回生效值：库中的值 → 目录默认值 → 环境变量默认值。
func (s *Service) Effective(ctx context.Context, key string, envDefault string) (string, error) {
	val, ok, err := s.Get(ctx, key)
	if err != nil {
		return "", err
	}
	if ok && val != nil {
		switch v := val.(type) {
		case string:
			if v != "" {
				return v, nil
			}
			// 空字符串视为未设置，继续往下回落。
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64), nil
		case bool:
			return strconv.FormatBool(v), nil
		default:
			return envDefault, nil
		}
	}
	// 回落一级：目录里的默认值。
	if meta, hit := Catalog[key]; hit && meta.DefaultValue != nil {
		switch d := meta.DefaultValue.(type) {
		case string:
			if d != "" {
				return d, nil
			}
		case bool:
			return strconv.FormatBool(d), nil
		case int:
			return strconv.Itoa(d), nil
		case int64:
			return strconv.FormatInt(d, 10), nil
		case float64:
			return strconv.FormatFloat(d, 'f', -1, 64), nil
		}
	}
	return envDefault, nil
}

// EffectiveDuration 读取一个时长类设置，返回 time.Duration。
//
// 目录里 embedding.timeout / rerank.timeout / etl.sync_interval / etl.avd_crawl_interval
// 的 value_type 是 number（秒），但历史数据与手工写入可能是 "30s" 这样的时长字符串。
// 这里两种都认：纯数字按秒解释，带单位的按 time.ParseDuration 解释。
// 值缺失或不可解析时回落到 envDefault。
func (s *Service) EffectiveDuration(ctx context.Context, key string, envDefault time.Duration) (time.Duration, error) {
	raw, err := s.Effective(ctx, key, "")
	if err != nil {
		return envDefault, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return envDefault, nil
	}
	if secs, convErr := strconv.ParseFloat(raw, 64); convErr == nil {
		if secs <= 0 {
			return envDefault, nil
		}
		return time.Duration(secs * float64(time.Second)), nil
	}
	d, parseErr := time.ParseDuration(raw)
	if parseErr != nil || d <= 0 {
		return envDefault, nil
	}
	return d, nil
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
//
// 值为 JSON null（键存在但未设置）时返回 nil；
// 敏感项若没有加密信封（例如 EnsureCatalog 刚建好、值还是 null），也按未设置处理。
func (s *Service) decode(raw []byte, isSecret bool) (any, error) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, nil
	}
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
	if !payload.Enc || payload.Data == "" {
		// 没有加密信封：该项尚未写入真实值。
		return nil, nil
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

// defaultValueJSON 把目录里的默认值转成可直接写入 jsonb 列的参数。
func defaultValueJSON(def any) any {
	if def == nil {
		return nil
	}
	raw, err := json.Marshal(def)
	if err != nil {
		return nil
	}
	return json.RawMessage(raw)
}
