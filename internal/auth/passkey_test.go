package auth_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// TestPasskeys_LoadEmpty 断言未设置凭据时返回空列表而不是错误。
func TestPasskeys_LoadEmpty(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	list, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		t.Fatalf("LoadPasskeys 返回错误：%v", err)
	}
	if len(list) != 0 {
		t.Errorf("凭据数 = %d，期望 0", len(list))
	}
}

// TestPasskeys_SaveAndLoad 断言凭据能原样往返。
func TestPasskeys_SaveAndLoad(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	created := time.Now().UTC().Format(time.RFC3339)
	want := []auth.PasskeyCredential{
		{
			ID:           "6f0a1a2c-1111-2222-3333-444455556666",
			CredentialID: "Y3JlZGVudGlhbA==",
			UserHandle:   "dXNlci1oYW5kbGU=",
			PublicKey:    "cHVibGljLWtleQ==",
			Algorithm:    -7,
			AAGUID:       "adce0002-35bc-c60a-648b-0b25f1f05503",
			SignCount:    3,
			Transports:   []string{"internal", "hybrid"},
			Name:         "MacBook Pro",
			CreatedAt:    created,
			LastUsedAt:   nil,
		},
		{
			ID:           "7a1b2c3d-5555-6666-7777-88889999aaaa",
			CredentialID: "c2Vjb25k",
			UserHandle:   "dXNlci1oYW5kbGU=",
			PublicKey:    "cHVibGljLWtleS0y",
			Algorithm:    -257,
			AAGUID:       "",
			SignCount:    0,
			Transports:   []string{},
			Name:         "",
			CreatedAt:    created,
			LastUsedAt:   &created,
		},
	}

	if err := auth.SavePasskeys(ctx, svc, want); err != nil {
		t.Fatalf("SavePasskeys 返回错误：%v", err)
	}

	got, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		t.Fatalf("LoadPasskeys 返回错误：%v", err)
	}
	if len(got) != len(want) {
		t.Fatalf("凭据数 = %d，期望 %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("第 %d 个凭据 = %+v，期望 %+v", i, got[i], want[i])
		}
	}
}

// TestPasskeys_StoredUnderAuthKey 断言凭据存在 system_settings 的 auth.passkeys 键下。
func TestPasskeys_StoredUnderAuthKey(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	if err := auth.SavePasskeys(ctx, svc, []auth.PasskeyCredential{{ID: "x"}}); err != nil {
		t.Fatalf("SavePasskeys 返回错误：%v", err)
	}

	var raw []byte
	if err := pool.QueryRow(ctx,
		`SELECT value FROM system_settings WHERE key = $1`, settings.KeyAuthPasskeys).Scan(&raw); err != nil {
		t.Fatalf("读取 %s 失败：%v", settings.KeyAuthPasskeys, err)
	}
	if len(raw) == 0 {
		t.Fatalf("%s 的值为空", settings.KeyAuthPasskeys)
	}
}

// TestPasskeys_SaveOverwrites 断言保存是整体覆盖而不是追加。
func TestPasskeys_SaveOverwrites(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	if err := auth.SavePasskeys(ctx, svc, []auth.PasskeyCredential{
		{ID: "a"}, {ID: "b"},
	}); err != nil {
		t.Fatalf("SavePasskeys 返回错误：%v", err)
	}
	if err := auth.SavePasskeys(ctx, svc, []auth.PasskeyCredential{{ID: "c"}}); err != nil {
		t.Fatalf("SavePasskeys 返回错误：%v", err)
	}

	list, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		t.Fatalf("LoadPasskeys 返回错误：%v", err)
	}
	if len(list) != 1 || list[0].ID != "c" {
		t.Errorf("凭据 = %+v，期望只有一条 c", list)
	}
}

// TestCheckPasskeySignCount 断言 sign_count 的克隆检测规则。
//
// WebAuthn 的 sign_count 只增不减：新的值不大于旧值说明认证器可能被克隆。
func TestCheckPasskeySignCount(t *testing.T) {
	cases := []struct {
		prev, next int64
		want       bool
	}{
		{0, 1, true},
		{0, 0, false},
		{3, 4, true},
		{3, 3, false},
		{3, 2, false},
		{5, 1, false},
	}
	for _, c := range cases {
		if got := auth.CheckPasskeySignCount(c.prev, c.next); got != c.want {
			t.Errorf("CheckPasskeySignCount(%d, %d) = %v，期望 %v", c.prev, c.next, got, c.want)
		}
	}
}
