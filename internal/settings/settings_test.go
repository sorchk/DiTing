package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

func newTestService(t *testing.T) (*Service, *pgxpool.Pool) {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	return New(pool, key), pool
}

func TestSetGet_SecretEncrypted(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-abcdef123456", true); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}

	// 库中不能是明文。
	var raw []byte
	if err := pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = $1`, KeyEmbeddingAPIKey).Scan(&raw); err != nil {
		t.Fatalf("读取库值失败：%v", err)
	}
	if strings.Contains(string(raw), "sk-abcdef123456") {
		t.Fatalf("库中存的是明文：%s", raw)
	}
	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("解析库值失败：%v", err)
	}
	if payload["enc"] != true {
		t.Errorf("密文标记 = %v，期望 true", payload["enc"])
	}

	// Get 返回明文。
	val, ok, err := svc.Get(ctx, KeyEmbeddingAPIKey)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "sk-abcdef123456" {
		t.Fatalf("读取结果 = (%v,%v)，期望 sk-abcdef123456", val, ok)
	}

	// All 只回显是否配置与提示。
	all, err := svc.All(ctx)
	if err != nil {
		t.Fatalf("读取全部设置失败：%v", err)
	}
	item, ok := all[KeyEmbeddingAPIKey].(map[string]any)
	if !ok {
		t.Fatalf("All 未返回敏感项映射：%v", all[KeyEmbeddingAPIKey])
	}
	if item["configured"] != true {
		t.Errorf("configured = %v，期望 true", item["configured"])
	}
	hint, _ := item["hint"].(string)
	if strings.Contains(hint, "sk-abcdef") {
		t.Errorf("提示泄露了明文前缀：%q", hint)
	}
	if !strings.HasSuffix(hint, "3456") {
		t.Errorf("提示 = %q，期望以末尾 3456 结尾", hint)
	}
}

func TestSetGet_PlainValue(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	var raw []byte
	if err := pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = $1`, KeyEmbeddingModel).Scan(&raw); err != nil {
		t.Fatalf("读取库值失败：%v", err)
	}
	if !strings.Contains(string(raw), "bge-m3") {
		t.Errorf("普通设置应明文存储，实际 %s", raw)
	}

	val, ok, err := svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "bge-m3" {
		t.Fatalf("读取结果 = (%v,%v)，期望 bge-m3", val, ok)
	}

	all, err := svc.All(ctx)
	if err != nil {
		t.Fatalf("读取全部设置失败：%v", err)
	}
	if all[KeyEmbeddingModel] != "bge-m3" {
		t.Errorf("All 返回 = %v，期望 bge-m3", all[KeyEmbeddingModel])
	}
}

func TestGet_MissingKey(t *testing.T) {
	svc, _ := newTestService(t)
	val, ok, err := svc.Get(context.Background(), KeyRerankModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok || val != nil {
		t.Errorf("不存在的设置应返回 (nil,false)，实际 (%v,%v)", val, ok)
	}
}

func TestEffective_FallsBackToEnvDefault(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	got, err := svc.Effective(ctx, KeyEmbeddingModel, "默认模型")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "默认模型" {
		t.Errorf("无设置时 = %q，期望回落环境变量默认值", got)
	}

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, err = svc.Effective(ctx, KeyEmbeddingModel, "默认模型")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "bge-m3" {
		t.Errorf("有设置时 = %q，期望 bge-m3", got)
	}
}

// TestEffective_FallsBackToDefaultValue 断言回落链 value → default_value → envDefault。
//
// catalog 里声明了默认值的键（auth.username = "DiTing"）在库里没有值时，
// 应先取 catalog 的默认值，再考虑环境变量默认值。
func TestEffective_FallsBackToDefaultValue(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// 库里有值时优先用库里的值。
	if err := svc.Set(ctx, KeyAuthUsername, "自定义", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, err := svc.Effective(ctx, KeyAuthUsername, "env-name")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "自定义" {
		t.Errorf("有设置时 = %q，期望 自定义", got)
	}

	// 库里的值是 JSON null（未设置）时，取 catalog 的默认值。
	if err := svc.Set(ctx, KeyAuthUsername, nil, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, err = svc.Effective(ctx, KeyAuthUsername, "env-name")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "DiTing" {
		t.Errorf("未设置时应取 catalog 默认值 = %q，期望 DiTing", got)
	}

	// 键不存在时，也取 catalog 的默认值。
	if err := svc.Delete(ctx, KeyAuthUsername); err != nil {
		t.Fatalf("删除设置失败：%v", err)
	}
	got, err = svc.Effective(ctx, KeyAuthUsername, "env-name")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "DiTing" {
		t.Errorf("键不存在时应取 catalog 默认值 = %q，期望 DiTing", got)
	}

	// catalog 里没有默认值的键，最终回落到环境变量默认值。
	got, err = svc.Effective(ctx, KeyEmbeddingModel, "env-model")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "env-model" {
		t.Errorf("无默认值时应取环境变量默认值 = %q，期望 env-model", got)
	}
}

// TestEnsureCatalog_WritesDefaultValue 断言 EnsureCatalog 把 catalog 的默认值写进库。
func TestEnsureCatalog_WritesDefaultValue(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("初始化 catalog 失败：%v", err)
	}

	var defRaw []byte
	if err := pool.QueryRow(ctx,
		`SELECT default_value FROM system_settings WHERE key = $1`,
		KeyAuthUsername).Scan(&defRaw); err != nil {
		t.Fatalf("读取默认值失败：%v", err)
	}
	var def any
	if err := json.Unmarshal(defRaw, &def); err != nil {
		t.Fatalf("解析默认值失败：%v", err)
	}
	if def != "DiTing" {
		t.Errorf("%s 的 default_value = %v，期望 DiTing", KeyAuthUsername, def)
	}

	// 没有默认值的键，default_value 应为 NULL（扫描到 []byte 是空切片）。
	var nullRaw []byte
	err := pool.QueryRow(ctx,
		`SELECT default_value FROM system_settings WHERE key = $1`,
		KeyEmbeddingBaseURL).Scan(&nullRaw)
	if err != nil {
		t.Fatalf("读取默认值失败：%v", err)
	}
	if len(nullRaw) != 0 {
		t.Errorf("%s 的 default_value 应为 NULL，实际 %s", KeyEmbeddingBaseURL, nullRaw)
	}
}

// TestEnsureCatalog_ValueIsNullAfterSeed 断言播种后所有键的值都是 JSON null（未设置）。
func TestEnsureCatalog_ValueIsNullAfterSeed(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("初始化 catalog 失败：%v", err)
	}

	var notNull int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM system_settings
		 WHERE jsonb_typeof(value) <> 'null'`).Scan(&notNull); err != nil {
		t.Fatalf("统计非空值失败：%v", err)
	}
	if notNull != 0 {
		t.Errorf("播种后有 %d 个键的值不是 JSON null", notNull)
	}
}

func TestInvalidate_ForcesReread(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	val, _, err := svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if val != "bge-m3" {
		t.Fatalf("读取结果 = %v，期望 bge-m3", val)
	}

	// 绕过服务直接改库。
	if _, err := pool.Exec(ctx,
		`UPDATE system_settings SET value = '"other-model"'::jsonb WHERE key = $1`,
		KeyEmbeddingModel); err != nil {
		t.Fatalf("直接改库失败：%v", err)
	}

	val, _, err = svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if val != "bge-m3" {
		t.Errorf("未失效缓存时应返回旧值，实际 %v", val)
	}

	svc.Invalidate()
	val, _, err = svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if val != "other-model" {
		t.Errorf("失效后应返回新值，实际 %v", val)
	}
}

func TestSet_InvalidatesCache(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	// 读一次把旧值放进缓存。
	if _, _, err := svc.Get(ctx, KeyEmbeddingModel); err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	// 再写一次，缓存必须失效，否则读到旧值。
	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-large", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	val, _, err := svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if val != "bge-large" {
		t.Errorf("写入后读取 = %v，期望最新值 bge-large", val)
	}
}

func TestSet_UpdatesMetadata(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyETLUserAgent, "diting/1.0", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	var gotAt time.Time
	if err := pool.QueryRow(ctx,
		`SELECT updated_at FROM system_settings WHERE key = $1`,
		KeyETLUserAgent).Scan(&gotAt); err != nil {
		t.Fatalf("读取元数据失败：%v", err)
	}
	if gotAt.IsZero() {
		t.Error("updated_at 未写入")
	}
}

func TestSet_SecretRequiresValidKey(t *testing.T) {
	pool := testsupport.NewTestDB(t)
	ctx := context.Background()
	if err := store.Migrate(ctx, pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	svc := New(pool, []byte("太短的密钥"))
	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-x", true); err == nil {
		t.Fatal("密钥长度不合法时应报错")
	}
}

// TestGetString_UnsetVsEmpty 断言「键不存在」「键存在但值为空串」「键存在但值是 JSON null」
// 三种状态在 GetString 下的区别。
//
// 口径：
//   - 空串是一个真实配置值，返回 ("", true, nil)；
//   - 不存在的键返回 ("", false, nil)；
//   - 值是 JSON null（键存在但未设置）返回 ("", true, nil)——与「空串」同值，
//     但存在性标志都是 true，调用方按 ok 判断「这一项有没有被配置过」。
func TestGetString_UnsetVsEmpty(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	// 空串：真实配置值。
	if err := svc.Set(ctx, "test.empty", "", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, ok, err := svc.GetString(ctx, "test.empty")
	if err != nil {
		t.Fatalf("读取字符串失败：%v", err)
	}
	if !ok || got != "" {
		t.Errorf("空串设置 = (%q,%v)，期望 (\"\",true)", got, ok)
	}

	// 不存在的键。
	got, ok, err = svc.GetString(ctx, "test.missing")
	if err != nil {
		t.Fatalf("读取字符串失败：%v", err)
	}
	if ok || got != "" {
		t.Errorf("不存在的键 = (%q,%v)，期望 (\"\",false)", got, ok)
	}

	// 键存在但值是 JSON null（未设置）。
	if _, err := pool.Exec(ctx,
		`INSERT INTO system_settings (key, value) VALUES ('test.null', 'null'::jsonb)`); err != nil {
		t.Fatalf("写入 JSON null 失败：%v", err)
	}
	got, ok, err = svc.GetString(ctx, "test.null")
	if err != nil {
		t.Fatalf("读取字符串失败：%v", err)
	}
	if !ok || got != "" {
		t.Errorf("JSON null 的键 = (%q,%v)，期望 (\"\",true)", got, ok)
	}
}

// TestGetBoolAndGetInt 断言布尔与整数的类型化读取。
//
// 口径：
//   - 写入 true / 42 后分别读出；
//   - 值是 JSON null 时返回零值（false / 0），但存在性标志仍是 true；
//   - 类型不匹配（字符串当整数读）返回错误。
func TestGetBoolAndGetInt(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, "test.flag", true, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	gotBool, ok, err := svc.GetBool(ctx, "test.flag")
	if err != nil {
		t.Fatalf("读取布尔失败：%v", err)
	}
	if !ok || !gotBool {
		t.Errorf("布尔 = (%v,%v)，期望 (true,true)", gotBool, ok)
	}

	if err := svc.Set(ctx, "test.count", 42, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	gotInt, ok, err := svc.GetInt(ctx, "test.count")
	if err != nil {
		t.Fatalf("读取整数失败：%v", err)
	}
	if !ok || gotInt != 42 {
		t.Errorf("整数 = (%v,%v)，期望 (42,true)", gotInt, ok)
	}

	// JSON null：零值 + 存在性为 true。
	if _, err := pool.Exec(ctx,
		`INSERT INTO system_settings (key, value) VALUES ('test.nullbool', 'null'::jsonb)`); err != nil {
		t.Fatalf("写入 JSON null 失败：%v", err)
	}
	gotBool, ok, err = svc.GetBool(ctx, "test.nullbool")
	if err != nil {
		t.Fatalf("读取布尔失败：%v", err)
	}
	if !ok || gotBool {
		t.Errorf("JSON null 的布尔 = (%v,%v)，期望 (false,true)", gotBool, ok)
	}
	gotInt, ok, err = svc.GetInt(ctx, "test.nullbool")
	if err != nil {
		t.Fatalf("读取整数失败：%v", err)
	}
	if !ok || gotInt != 0 {
		t.Errorf("JSON null 的整数 = (%v,%v)，期望 (0,true)", gotInt, ok)
	}

	// 类型不匹配必须报错。
	if err := svc.Set(ctx, "test.text", "不是数字", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if _, _, err := svc.GetInt(ctx, "test.text"); err == nil {
		t.Error("把字符串当整数读应报错")
	}
}

// TestGetJSON 断言 JSON 值的类型化读取。
//
// 口径：
//   - 写入 []map[string]any 后能读回同样结构；
//   - 键不存在时返回 false，且不改动目标变量。
func TestGetJSON(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	payload := []map[string]any{{"id": "a"}}
	if err := svc.Set(ctx, "test.json", payload, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	var got []map[string]any
	ok, err := svc.GetJSON(ctx, "test.json", &got)
	if err != nil {
		t.Fatalf("读取 JSON 失败：%v", err)
	}
	if !ok {
		t.Fatal("已存在的键应返回 true")
	}
	if len(got) != 1 || got[0]["id"] != "a" {
		t.Errorf("JSON = %v，期望 [{id:a}]", got)
	}

	// 键不存在：不改动目标变量。
	before := len(got)
	ok, err = svc.GetJSON(ctx, "test.missing", &got)
	if err != nil {
		t.Fatalf("读取 JSON 失败：%v", err)
	}
	if ok {
		t.Error("不存在的键应返回 false")
	}
	if len(got) != before {
		t.Errorf("键不存在时目标变量被改动：%v", got)
	}
}

// TestItems_ReturnsCatalogMetadata 断言 EnsureCatalog 之后 Items 能带回 catalog 元数据。
func TestItems_ReturnsCatalogMetadata(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("初始化 catalog 失败：%v", err)
	}
	items, err := svc.Items(ctx, "")
	if err != nil {
		t.Fatalf("读取设置项失败：%v", err)
	}

	byKey := make(map[string]Item, len(items))
	for _, it := range items {
		byKey[it.Key] = it
	}

	username, ok := byKey[KeyAuthUsername]
	if !ok {
		t.Fatalf("Items 未返回 %s，实际键位：%v", KeyAuthUsername, byKey)
	}
	if username.Label != "系统显示名" {
		t.Errorf("%s 的 Label = %q，期望 系统显示名", KeyAuthUsername, username.Label)
	}
	if username.Group != "auth" {
		t.Errorf("%s 的 Group = %q，期望 auth", KeyAuthUsername, username.Group)
	}
	if !username.ReadOnly {
		t.Errorf("%s 应为只读项", KeyAuthUsername)
	}

	apiKey, ok := byKey[KeyEmbeddingAPIKey]
	if !ok {
		t.Fatalf("Items 未返回 %s", KeyEmbeddingAPIKey)
	}
	if !apiKey.IsSecret {
		t.Errorf("%s 应为敏感项", KeyEmbeddingAPIKey)
	}
}

// TestItems_SecretValueRedacted 断言敏感项在 Items 里不回显明文。
//
// 口径：Value 为空、Configured 为 true、Hint 非空且不含明文。
func TestItems_SecretValueRedacted(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-secret-value", true); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	items, err := svc.Items(ctx, "")
	if err != nil {
		t.Fatalf("读取设置项失败：%v", err)
	}

	var found bool
	for _, it := range items {
		if it.Key != KeyEmbeddingAPIKey {
			continue
		}
		found = true
		if it.Value != nil && it.Value != "" {
			t.Errorf("敏感项回显了明文：%v", it.Value)
		}
		if !it.Configured {
			t.Error("敏感项已配置，Configured 应为 true")
		}
		if it.Hint == "" {
			t.Error("敏感项的 Hint 不应为空")
		}
		if strings.Contains(it.Hint, "sk-secret-value") {
			t.Errorf("Hint 泄露了明文：%q", it.Hint)
		}
	}
	if !found {
		t.Fatalf("Items 未返回 %s", KeyEmbeddingAPIKey)
	}
}

// TestItems_SecretUnsetDoesNotDecrypt 断言「敏感但未设置」的项不会被解密。
//
// auth.otp_secret 就是这种情形：is_secret=true 但值是 JSON null。
// 此时不能调用解密（会报「密文长度不合法」），Configured 应为 false、Hint 为空。
func TestItems_SecretUnsetDoesNotDecrypt(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx,
		`INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
		 VALUES ('auth.otp_secret', 'TOTP 密钥', 'null'::jsonb, 'string', 'auth', TRUE, TRUE, 100)`); err != nil {
		t.Fatalf("写入敏感空值失败：%v", err)
	}
	items, err := svc.Items(ctx, "")
	if err != nil {
		t.Fatalf("读取设置项失败：%v", err)
	}
	for _, it := range items {
		if it.Key != KeyAuthOTPSecret {
			continue
		}
		if it.Configured {
			t.Error("值为 JSON null 的敏感项，Configured 应为 false")
		}
		if it.Hint != "" {
			t.Errorf("值为 JSON null 的敏感项，Hint 应为空，实际 %q", it.Hint)
		}
		return
	}
	t.Fatalf("Items 未返回 %s", KeyAuthOTPSecret)
}

// TestEnsureCatalog_DoesNotOverwriteValue 断言 EnsureCatalog 不会覆盖已写入的真实值。
func TestEnsureCatalog_DoesNotOverwriteValue(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingBaseURL, "https://x", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("初始化 catalog 失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, KeyEmbeddingBaseURL)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "https://x" {
		t.Errorf("EnsureCatalog 覆盖了已有值 = (%v,%v)，期望 https://x", val, ok)
	}
}

// TestEnsureCatalog_DoesNotOverwriteIsSecret 断言 EnsureCatalog 不会把敏感项改成非敏感项。
//
// 若冲突时把 is_secret 覆盖成 FALSE，已加密的密文会被当成明文读出来，
// 密钥就等于泄露了。因此冲突时只更新元数据列，不动 is_secret。
func TestEnsureCatalog_DoesNotOverwriteIsSecret(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-1", true); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("初始化 catalog 失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, KeyEmbeddingAPIKey)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "sk-1" {
		t.Errorf("EnsureCatalog 后 = (%v,%v)，期望仍能解出 sk-1", val, ok)
	}
}

// TestDelete 断言删除后键不再存在。
func TestDelete(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, "test.del", "值", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.Delete(ctx, "test.del"); err != nil {
		t.Fatalf("删除设置失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, "test.del")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok || val != nil {
		t.Errorf("删除后应返回 (nil,false)，实际 (%v,%v)", val, ok)
	}
}

// TestGet_SecretUnsetDoesNotDecrypt 断言「敏感但未设置」的键读取时不解密。
//
// EnsureCatalog 会给所有 catalog 键写入 'null'::jsonb，其中包括敏感键
// （auth.otp_secret / auth.setup_token / embedding.api_key …）。
// 这些键没有密文，若直接调 decrypt 会报「密文长度不合法」。
// 正确做法：值是 JSON null 时跳过解密，按「未设置」返回 (nil, true, nil)。
func TestGet_SecretUnsetDoesNotDecrypt(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx,
		`INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
		 VALUES ('auth.otp_secret', 'TOTP 密钥', 'null'::jsonb, 'string', 'auth', TRUE, TRUE, 100)`); err != nil {
		t.Fatalf("写入敏感空值失败：%v", err)
	}

	val, ok, err := svc.Get(ctx, KeyAuthOTPSecret)
	if err != nil {
		t.Fatalf("读取敏感空值失败：%v", err)
	}
	if !ok || val != nil {
		t.Errorf("敏感空值应返回 (nil,true)，实际 (%v,%v)", val, ok)
	}
}

// TestAll_SecretUnsetDoesNotDecrypt 断言 All 遇到敏感空值也不解密。
func TestAll_SecretUnsetDoesNotDecrypt(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx,
		`INSERT INTO system_settings (key, name, value, value_type, group_name, is_secret, is_readonly, sort_order)
		 VALUES ('auth.otp_secret', 'TOTP 密钥', 'null'::jsonb, 'string', 'auth', TRUE, TRUE, 100)`); err != nil {
		t.Fatalf("写入敏感空值失败：%v", err)
	}

	all, err := svc.All(ctx)
	if err != nil {
		t.Fatalf("读取全部设置失败：%v", err)
	}
	entry, ok := all[KeyAuthOTPSecret]
	if !ok {
		t.Fatalf("All 未返回 %s", KeyAuthOTPSecret)
	}
	meta, isMap := entry.(map[string]any)
	if !isMap {
		t.Fatalf("敏感项应返回 configured/hint 结构，实际 %T", entry)
	}
	if configured, _ := meta["configured"].(bool); configured {
		t.Error("敏感空值的 configured 应为 false")
	}
}

// TestGet_SecretWithNullValue 断言「敏感 + JSON null 值」的键在三个读接口上都不报错。
//
// 这正是 T1 迁移留下的真实数据形态：users.otp_secret_encrypted 为 NULL 时，
// 迁移把 auth.otp_secret 写成 'null'::jsonb，但 is_secret 仍是 TRUE。
// 若读接口直接解密，会报「密文长度不合法」，把整个设置列表接口打挂。
//
// 本用例走 Set(ctx, key, nil, true) 这条写入路径（写 JSON null，不加密），
// 用来覆盖「应用主动把某个敏感项置为未设置」的场景。
func TestGet_SecretWithNullValue(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyAuthOTPSecret, nil, true); err != nil {
		t.Fatalf("写入敏感空值失败：%v", err)
	}

	// Get：键存在但未设置，不报错。
	val, ok, err := svc.Get(ctx, KeyAuthOTPSecret)
	if err != nil {
		t.Fatalf("Get 敏感空值不应报错：%v", err)
	}
	if !ok || val != nil {
		t.Errorf("Get 敏感空值 = (%v,%v)，期望 (nil,true)", val, ok)
	}

	// All：整体不报错。
	all, err := svc.All(ctx)
	if err != nil {
		t.Fatalf("All 遇到敏感空值不应报错：%v", err)
	}
	if entry, exists := all[KeyAuthOTPSecret]; exists {
		meta, isMap := entry.(map[string]any)
		if !isMap {
			t.Fatalf("敏感项应返回 configured/hint 结构，实际 %T", entry)
		}
		if configured, _ := meta["configured"].(bool); configured {
			t.Error("敏感空值的 configured 应为 false")
		}
	}

	// Items：Configured=false、Hint 为空、Value 为空。
	items, err := svc.Items(ctx, "")
	if err != nil {
		t.Fatalf("Items 遇到敏感空值不应报错：%v", err)
	}
	for _, it := range items {
		if it.Key != KeyAuthOTPSecret {
			continue
		}
		if it.Configured {
			t.Error("Items 敏感空值的 Configured 应为 false")
		}
		if it.Hint != "" {
			t.Errorf("Items 敏感空值的 Hint 应为空，实际 %q", it.Hint)
		}
		if it.Value != nil && it.Value != "" {
			t.Errorf("Items 敏感空值的 Value 应为空，实际 %v", it.Value)
		}
		return
	}
	t.Fatalf("Items 未返回 %s", KeyAuthOTPSecret)
}
