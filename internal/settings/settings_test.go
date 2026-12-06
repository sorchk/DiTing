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

func TestEffective_FallsBackToCatalogDefault(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// 目录里有默认值时应先回落目录默认值，再回落环境变量默认值。
	got, err := svc.Effective(ctx, KeyAuthUsername, "环境变量名字")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "DiTing" {
		t.Errorf("目录默认值回落 = %q，期望 DiTing", got)
	}

	got, err = svc.Effective(ctx, KeyEmbeddingModel, "环境变量名字")
	if err != nil {
		t.Fatalf("读取生效值失败：%v", err)
	}
	if got != "环境变量名字" {
		t.Errorf("无目录默认值时应回落环境变量默认值，实际 %q", got)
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
	var name, valueType, group string
	var sortOrder int
	var updatedAt time.Time
	if err := pool.QueryRow(ctx,
		`SELECT name, value_type, group_name, sort_order, updated_at FROM system_settings WHERE key = $1`,
		KeyETLUserAgent).Scan(&name, &valueType, &group, &sortOrder, &updatedAt); err != nil {
		t.Fatalf("读取元数据失败：%v", err)
	}
	if name != "抓取 User-Agent" {
		t.Errorf("name = %q，期望取自目录的展示名", name)
	}
	if valueType != TypeString {
		t.Errorf("value_type = %q，期望 %s", valueType, TypeString)
	}
	if group != GroupETL {
		t.Errorf("group_name = %q，期望 %s", group, GroupETL)
	}
	if sortOrder == 0 {
		t.Error("sort_order 未写入")
	}
	if updatedAt.IsZero() {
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

// —— Task 2 新增用例 ——

// TestGetString_UnsetVsEmpty 区分「键不存在」「键存在但值是 JSON null」「键存在且值为空字符串」。
func TestGetString_UnsetVsEmpty(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	// 键不存在。
	got, ok, err := svc.GetString(ctx, "test.missing")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok {
		t.Errorf("键不存在时第二个返回值 = %v，期望 false", ok)
	}
	if got != "" {
		t.Errorf("键不存在时值 = %q，期望空串", got)
	}

	// 键存在且值为空字符串。
	if err := svc.Set(ctx, "test.empty", "", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, ok, err = svc.GetString(ctx, "test.empty")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok {
		t.Error("键存在时第二个返回值 = false，期望 true")
	}
	if got != "" {
		t.Errorf("空字符串值 = %q，期望空串", got)
	}

	// 键存在但值是 JSON null（存在但未设置）。
	if err := svc.Set(ctx, "test.null", nil, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	got, ok, err = svc.GetString(ctx, "test.null")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok {
		t.Error("JSON null 的键第二个返回值 = false，期望 true")
	}
	if got != "" {
		t.Errorf("JSON null 的值 = %q，期望空串", got)
	}
}

// TestGetBoolAndGetInt 覆盖布尔与整数的读取，含 JSON null 的情形。
func TestGetBoolAndGetInt(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, "test.bool", true, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	b, ok, err := svc.GetBool(ctx, "test.bool")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || !b {
		t.Errorf("GetBool = (%v,%v)，期望 (true,true)", b, ok)
	}

	if err := svc.Set(ctx, "test.int", 42, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	n, ok, err := svc.GetInt(ctx, "test.int")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || n != 42 {
		t.Errorf("GetInt = (%v,%v)，期望 (42,true)", n, ok)
	}

	// JSON null：值取零值，但键存在。
	if err := svc.Set(ctx, "test.bool.null", nil, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	b, ok, err = svc.GetBool(ctx, "test.bool.null")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok {
		t.Error("JSON null 的键第二个返回值 = false，期望 true")
	}
	if b {
		t.Error("JSON null 的布尔值 = true，期望 false")
	}

	if err := svc.Set(ctx, "test.int.null", nil, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	n, ok, err = svc.GetInt(ctx, "test.int.null")
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok {
		t.Error("JSON null 的键第二个返回值 = false，期望 true")
	}
	if n != 0 {
		t.Errorf("JSON null 的整数值 = %d，期望 0", n)
	}

	// 类型不匹配要报错。
	if err := svc.Set(ctx, "test.not_int", "abc", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if _, _, err := svc.GetInt(ctx, "test.not_int"); err == nil {
		t.Error("字符串值按整数读取时应报错")
	}
}

// TestGetJSON 覆盖 JSON 结构读取与「键不存在时不改动目标变量」。
func TestGetJSON(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, "test.json", []map[string]any{{"id": "a"}}, false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	var got []map[string]any
	ok, err := svc.GetJSON(ctx, "test.json", &got)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok {
		t.Fatal("键存在时返回值 = false，期望 true")
	}
	if len(got) != 1 || got[0]["id"] != "a" {
		t.Errorf("解析结果 = %v，期望 [{id:a}]", got)
	}

	// 键不存在：返回 false，且不改动目标变量。
	target := []map[string]any{{"id": "keep"}}
	ok, err = svc.GetJSON(ctx, "test.json.missing", &target)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok {
		t.Error("键不存在时返回值 = true，期望 false")
	}
	if len(target) != 1 || target[0]["id"] != "keep" {
		t.Errorf("键不存在时目标变量被改动：%v", target)
	}
}

// TestItems_ReturnsCatalogMetadata 校验 Items 返回的是目录里的元数据。
func TestItems_ReturnsCatalogMetadata(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("同步目录失败：%v", err)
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
		t.Fatalf("Items 未返回 %s", KeyAuthUsername)
	}
	if username.Name != "系统显示名" {
		t.Errorf("Name = %q，期望 系统显示名", username.Name)
	}
	if username.Group != GroupAuth {
		t.Errorf("Group = %q，期望 %s", username.Group, GroupAuth)
	}
	if !username.IsReadonly {
		t.Error("IsReadonly = false，期望 true")
	}

	apiKey, ok := byKey[KeyEmbeddingAPIKey]
	if !ok {
		t.Fatalf("Items 未返回 %s", KeyEmbeddingAPIKey)
	}
	if !apiKey.IsSecret {
		t.Error("IsSecret = false，期望 true")
	}
	if apiKey.ValueType != TypeString {
		t.Errorf("ValueType = %q，期望 %s", apiKey.ValueType, TypeString)
	}

	// 按分组过滤。
	authItems, err := svc.Items(ctx, GroupAuth)
	if err != nil {
		t.Fatalf("读取设置项失败：%v", err)
	}
	if len(authItems) == 0 {
		t.Fatal("按分组过滤后没有返回 auth 分组的项")
	}
	for _, it := range authItems {
		if it.Group != GroupAuth {
			t.Errorf("分组过滤失效：%s 的分组是 %s", it.Key, it.Group)
		}
	}
}

// TestItems_SecretValueRedacted 校验敏感项在 Items 里不回显明文。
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

	var found *Item
	for i := range items {
		if items[i].Key == KeyEmbeddingAPIKey {
			found = &items[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("Items 未返回 %s", KeyEmbeddingAPIKey)
	}
	if found.Value != "" {
		t.Errorf("敏感项 Value = %v，期望空", found.Value)
	}
	if !found.Configured {
		t.Error("敏感项 Configured = false，期望 true")
	}
	if found.Hint == "" {
		t.Error("敏感项 Hint 为空")
	}
	if found.Hint == "sk-secret-value" {
		t.Errorf("Hint 泄露了明文：%q", found.Hint)
	}
	if strings.Contains(found.Hint, "sk-secret") {
		t.Errorf("Hint 泄露了明文前缀：%q", found.Hint)
	}
}

// TestEnsureCatalog_DoesNotOverwriteValue 校验目录同步不覆盖已有值。
func TestEnsureCatalog_DoesNotOverwriteValue(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingBaseURL, "https://x", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("同步目录失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, KeyEmbeddingBaseURL)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "https://x" {
		t.Errorf("同步目录后值 = (%v,%v)，期望 https://x", val, ok)
	}
}

// TestEnsureCatalog_DoesNotOverwriteIsSecret 校验目录同步不覆盖敏感标记（否则密文会被当成明文）。
func TestEnsureCatalog_DoesNotOverwriteIsSecret(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-1", true); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.EnsureCatalog(ctx); err != nil {
		t.Fatalf("同步目录失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, KeyEmbeddingAPIKey)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if !ok || val != "sk-1" {
		t.Errorf("同步目录后值 = (%v,%v)，期望 sk-1", val, ok)
	}
}

// TestDelete 校验删除后该项回到「不存在」。
func TestDelete(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	if err := svc.Delete(ctx, KeyEmbeddingModel); err != nil {
		t.Fatalf("删除设置失败：%v", err)
	}
	val, ok, err := svc.Get(ctx, KeyEmbeddingModel)
	if err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	if ok || val != nil {
		t.Errorf("删除后读取 = (%v,%v)，期望 (nil,false)", val, ok)
	}

	// 删不存在的键不算错误。
	if err := svc.Delete(ctx, "test.not.exists"); err != nil {
		t.Errorf("删除不存在的键不应报错：%v", err)
	}
}
