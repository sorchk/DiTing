package settings

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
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

	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-abcdef123456", true, nil); err != nil {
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

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false, nil); err != nil {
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

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false, nil); err != nil {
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

func TestInvalidate_ForcesReread(t *testing.T) {
	svc, pool := newTestService(t)
	ctx := context.Background()

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false, nil); err != nil {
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

	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-m3", false, nil); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	// 读一次把旧值放进缓存。
	if _, _, err := svc.Get(ctx, KeyEmbeddingModel); err != nil {
		t.Fatalf("读取设置失败：%v", err)
	}
	// 再写一次，缓存必须失效，否则读到旧值。
	if err := svc.Set(ctx, KeyEmbeddingModel, "bge-large", false, nil); err != nil {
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

	by := uuid.New()
	// updated_by 有指向 users 的外键，需要先落一个用户。
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, username, password_hash) VALUES ($1,'admin','x')`, by); err != nil {
		t.Fatalf("写入用户失败：%v", err)
	}
	if err := svc.Set(ctx, KeyETLUserAgent, "diting/1.0", false, &by); err != nil {
		t.Fatalf("写入设置失败：%v", err)
	}
	var gotBy *uuid.UUID
	var gotAt time.Time
	if err := pool.QueryRow(ctx,
		`SELECT updated_by, updated_at FROM system_settings WHERE key = $1`,
		KeyETLUserAgent).Scan(&gotBy, &gotAt); err != nil {
		t.Fatalf("读取元数据失败：%v", err)
	}
	if gotBy == nil || *gotBy != by {
		t.Errorf("updated_by = %v，期望 %v", gotBy, by)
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
	if err := svc.Set(ctx, KeyEmbeddingAPIKey, "sk-x", true, nil); err == nil {
		t.Fatal("密钥长度不合法时应报错")
	}
}
