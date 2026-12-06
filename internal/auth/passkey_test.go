package auth_test

import (
	"context"
	"testing"

	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/settings"
)

// TestPasskey_CheckPasskeySignCount 校验签名计数只有「增长」才算正常。
//
// WebAuthn 的 sign_count 只增不减：不增或倒退说明认证器可能被克隆。
func TestPasskey_CheckPasskeySignCount(t *testing.T) {
	cases := []struct {
		name string
		prev int64
		next int64
		want bool
	}{
		{"首次使用", 0, 1, true},
		{"正常递增", 5, 6, true},
		{"大幅递增", 100, 5000, true},
		{"计数不变", 7, 7, false},
		{"计数倒退", 9, 3, false},
		{"计数归零", 9, 0, false},
	}
	for _, c := range cases {
		if got := auth.CheckPasskeySignCount(c.prev, c.next); got != c.want {
			t.Errorf("%s：CheckPasskeySignCount(%d, %d) = %v，期望 %v",
				c.name, c.prev, c.next, got, c.want)
		}
	}
}

// TestPasskey_LoadSaveRoundTrip 校验 Passkey 列表能经 settings 存取往返。
func TestPasskey_LoadSaveRoundTrip(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()
	svc := newTestSettings(t, pool)

	// 没有任何凭据时返回空列表且不报错。
	list, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		t.Fatalf("读取 Passkey 列表失败：%v", err)
	}
	if len(list) != 0 {
		t.Fatalf("初始应没有凭据，实际 %d 条", len(list))
	}

	want := []auth.PasskeyCredential{
		{
			ID:           "11111111-1111-1111-1111-111111111111",
			CredentialID: "Y3JlZA",
			UserHandle:   "dXNlcg",
			PublicKey:    "cGs",
			Algorithm:    -7,
			AAGUID:       "00000000-0000-0000-0000-000000000000",
			SignCount:    3,
			Transports:   []string{"internal", "hybrid"},
			Name:         "MacBook 触控 ID",
			CreatedAt:    "2026-12-05T09:00:00Z",
		},
	}
	if err := auth.SavePasskeys(ctx, svc, want); err != nil {
		t.Fatalf("保存 Passkey 列表失败：%v", err)
	}

	got, err := auth.LoadPasskeys(ctx, svc)
	if err != nil {
		t.Fatalf("读取 Passkey 列表失败：%v", err)
	}
	if len(got) != 1 {
		t.Fatalf("期望 1 条凭据，实际 %d 条", len(got))
	}
	if got[0].ID != want[0].ID {
		t.Errorf("凭据 ID = %q，期望 %q", got[0].ID, want[0].ID)
	}
	if got[0].CredentialID != want[0].CredentialID {
		t.Errorf("凭据 ID(base64) = %q，期望 %q", got[0].CredentialID, want[0].CredentialID)
	}
	if got[0].Algorithm != want[0].Algorithm {
		t.Errorf("算法 = %d，期望 %d", got[0].Algorithm, want[0].Algorithm)
	}
	if got[0].SignCount != want[0].SignCount {
		t.Errorf("签名计数 = %d，期望 %d", got[0].SignCount, want[0].SignCount)
	}
	if len(got[0].Transports) != 2 || got[0].Transports[0] != "internal" {
		t.Errorf("传输方式 = %v，期望 [internal hybrid]", got[0].Transports)
	}
	if got[0].LastUsedAt != nil {
		t.Errorf("最近使用时间 = %v，期望 nil", *got[0].LastUsedAt)
	}

	// 落库的键是 auth.passkeys。
	ok, err := svc.GetJSON(ctx, settings.KeyAuthPasskeys, &got)
	if err != nil {
		t.Fatalf("读取 %s 失败：%v", settings.KeyAuthPasskeys, err)
	}
	if !ok {
		t.Fatalf("%s 应存在", settings.KeyAuthPasskeys)
	}
}

// TestPasskey_LoadWithoutSettingsService 断言未配置设置服务时返回错误而不是 panic。
func TestPasskey_LoadWithoutSettingsService(t *testing.T) {
	if _, err := auth.LoadPasskeys(context.Background(), nil); err == nil {
		t.Error("未配置设置服务时应返回错误")
	}
	if err := auth.SavePasskeys(context.Background(), nil, nil); err == nil {
		t.Error("未配置设置服务时应返回错误")
	}
}
