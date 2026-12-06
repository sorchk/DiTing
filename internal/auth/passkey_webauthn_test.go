package auth

// 本文件测试 Passkey 协议封装（internal/auth/passkey_webauthn.go）。
//
// 覆盖三类内容：服务构造的参数校验、凭据结构与 WebAuthn 记录之间的转换、
// 以及注册/断言选项的形状。真正的签名校验需要真实认证器，不在此覆盖范围内。

import (
	"bytes"
	"encoding/base64"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// testUserHandle 是测试用的用户句柄（16 字节）。
var testUserHandle = []byte("0123456789abcdef")

// TestNewPasskeyService_参数校验 断言非法的依赖方配置会被拒绝。
func TestNewPasskeyService_参数校验(t *testing.T) {
	cases := []struct {
		name     string
		rpID     string
		rpOrigin string
		wantErr  bool
	}{
		{name: "正常配置", rpID: "localhost", rpOrigin: "http://localhost:9191"},
		{name: "缺少依赖方 ID", rpID: "", rpOrigin: "http://localhost:9191", wantErr: true},
		{name: "缺少来源", rpID: "localhost", rpOrigin: "", wantErr: true},
		{name: "依赖方 ID 是 IP", rpID: "127.0.0.1", rpOrigin: "http://127.0.0.1:9191", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := NewPasskeyService(tc.rpID, "谛听", tc.rpOrigin)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewPasskeyService(%q, %q) 期望报错，实际成功", tc.rpID, tc.rpOrigin)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewPasskeyService 返回错误：%v", err)
			}
			if svc == nil {
				t.Fatal("服务为空")
			}
		})
	}
}

// TestPasskeyCloneSuspected 断言签名计数器的克隆判定规则。
func TestPasskeyCloneSuspected(t *testing.T) {
	cases := []struct {
		prev int64
		next int64
		want bool
	}{
		{prev: 0, next: 0, want: false}, // 认证器不支持计数器，不作判断
		{prev: 0, next: 5, want: false},
		{prev: 5, next: 6, want: false},
		{prev: 5, next: 5, want: true},
		{prev: 5, next: 3, want: true},
	}

	for _, tc := range cases {
		got := PasskeyCloneSuspected(tc.prev, tc.next)
		if got != tc.want {
			t.Errorf("PasskeyCloneSuspected(%d, %d) = %v，期望 %v", tc.prev, tc.next, got, tc.want)
		}
	}
}

// TestNewPasskeyCredential 断言凭据记录的编码与字段映射。
func TestNewPasskeyCredential(t *testing.T) {
	aaguid := []byte{
		0xad, 0xce, 0x00, 0x02, 0x35, 0xbc, 0xc6, 0x0a,
		0x64, 0x8b, 0x0b, 0x25, 0xf1, 0xf0, 0x55, 0x03,
	}
	cred := &webauthn.Credential{
		ID:        []byte{0x01, 0x02, 0x03},
		PublicKey: []byte{0x0a, 0x0b, 0x0c},
		Transport: []protocol.AuthenticatorTransport{
			protocol.Internal,
			protocol.Hybrid,
		},
		Flags: webauthn.CredentialFlags{
			UserPresent:    true,
			UserVerified:   true,
			BackupEligible: true,
			BackupState:    true,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    aaguid,
			SignCount: 7,
		},
		Attestation: webauthn.CredentialAttestation{
			PublicKeyAlgorithm: -7,
		},
	}

	got, err := newPasskeyCredential(cred, testUserHandle, "MacBook Pro")
	if err != nil {
		t.Fatalf("newPasskeyCredential 返回错误：%v", err)
	}

	if got.ID == "" {
		t.Error("凭据 ID 为空")
	}
	if want := base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02, 0x03}); got.CredentialID != want {
		t.Errorf("凭据 ID 编码 = %q，期望 %q", got.CredentialID, want)
	}
	if want := base64.RawURLEncoding.EncodeToString(testUserHandle); got.UserHandle != want {
		t.Errorf("用户句柄编码 = %q，期望 %q", got.UserHandle, want)
	}
	if want := base64.RawURLEncoding.EncodeToString([]byte{0x0a, 0x0b, 0x0c}); got.PublicKey != want {
		t.Errorf("公钥编码 = %q，期望 %q", got.PublicKey, want)
	}
	if got.Algorithm != -7 {
		t.Errorf("算法 = %d，期望 -7", got.Algorithm)
	}
	if got.AAGUID != "adce0002-35bc-c60a-648b-0b25f1f05503" {
		t.Errorf("AAGUID = %q，期望 adce0002-35bc-c60a-648b-0b25f1f05503", got.AAGUID)
	}
	if got.SignCount != 7 {
		t.Errorf("签名计数器 = %d，期望 7", got.SignCount)
	}
	if len(got.Transports) != 2 || got.Transports[0] != "internal" || got.Transports[1] != "hybrid" {
		t.Errorf("传输方式 = %v，期望 [internal hybrid]", got.Transports)
	}
	if got.Name != "MacBook Pro" {
		t.Errorf("名称 = %q，期望 MacBook Pro", got.Name)
	}
	if got.CreatedAt == "" {
		t.Error("创建时间为空")
	}
	if got.LastUsedAt != nil {
		t.Error("新凭据不应有最近使用时间")
	}
	if !got.BackupEligible || !got.BackupState || !got.UserVerified {
		t.Errorf("备份与用户验证标志 = %v/%v/%v，期望均为真",
			got.BackupEligible, got.BackupState, got.UserVerified)
	}
}

// TestNewPasskeyCredential_空ID 断言认证器没返回凭据 ID 时报错。
func TestNewPasskeyCredential_空ID(t *testing.T) {
	if _, err := newPasskeyCredential(&webauthn.Credential{}, testUserHandle, "x"); err == nil {
		t.Fatal("期望报错，实际成功")
	}
}

// TestWebauthnCredential_往返 断言存储结构能还原成 WebAuthn 凭据记录。
func TestWebauthnCredential_往返(t *testing.T) {
	item := PasskeyCredential{
		ID:             "6f0a1a2c-1111-2222-3333-444455556666",
		CredentialID:   base64.RawURLEncoding.EncodeToString([]byte{0x01, 0x02}),
		UserHandle:     base64.RawURLEncoding.EncodeToString(testUserHandle),
		PublicKey:      base64.RawURLEncoding.EncodeToString([]byte{0x09, 0x08}),
		Algorithm:      -7,
		AAGUID:         "adce0002-35bc-c60a-648b-0b25f1f05503",
		SignCount:      12,
		Transports:     []string{"internal"},
		Name:           "手机",
		BackupEligible: true,
		BackupState:    true,
		UserVerified:   true,
	}

	cred, err := webauthnCredential(item)
	if err != nil {
		t.Fatalf("webauthnCredential 返回错误：%v", err)
	}
	if !bytes.Equal(cred.ID, []byte{0x01, 0x02}) {
		t.Errorf("凭据 ID = %v，期望 [1 2]", cred.ID)
	}
	if !bytes.Equal(cred.PublicKey, []byte{0x09, 0x08}) {
		t.Errorf("公钥 = %v，期望 [9 8]", cred.PublicKey)
	}
	if cred.Authenticator.SignCount != 12 {
		t.Errorf("签名计数器 = %d，期望 12", cred.Authenticator.SignCount)
	}
	if !cred.Flags.BackupEligible || !cred.Flags.BackupState || !cred.Flags.UserVerified {
		t.Error("备份与用户验证标志未还原")
	}
	if len(cred.Transport) != 1 || cred.Transport[0] != protocol.Internal {
		t.Errorf("传输方式 = %v，期望 [internal]", cred.Transport)
	}
}

// TestWebauthnCredential_非法编码 断言凭据 ID 不是 base64 时报错。
func TestWebauthnCredential_非法编码(t *testing.T) {
	item := PasskeyCredential{ID: "x", CredentialID: "!!!", PublicKey: "aGk"}
	if _, err := webauthnCredential(item); err == nil {
		t.Fatal("期望报错，实际成功")
	}
}

// TestMergeCredential 断言校验后的状态会合并回存储条目。
func TestMergeCredential(t *testing.T) {
	rawID := []byte{0x01, 0x02, 0x03}
	list := []PasskeyCredential{
		{
			ID:           "a",
			CredentialID: base64.RawURLEncoding.EncodeToString(rawID),
			PublicKey:    base64.RawURLEncoding.EncodeToString([]byte{0x0a}),
			Name:         "笔记本",
			SignCount:    3,
			UserVerified: true,
		},
		{
			ID:           "b",
			CredentialID: base64.RawURLEncoding.EncodeToString([]byte{0x04}),
			PublicKey:    base64.RawURLEncoding.EncodeToString([]byte{0x0b}),
			Name:         "手机",
		},
	}
	verified := &webauthn.Credential{
		ID:        rawID,
		PublicKey: []byte{0x0a},
		Authenticator: webauthn.Authenticator{
			SignCount: 9,
		},
		Flags: webauthn.CredentialFlags{
			UserPresent:  true,
			BackupState:  true,
			UserVerified: false,
		},
	}

	updated, err := mergeCredential(list, verified)
	if err != nil {
		t.Fatalf("mergeCredential 返回错误：%v", err)
	}
	if updated.ID != "a" {
		t.Errorf("合并到了错误的条目：%s", updated.ID)
	}
	if updated.SignCount != 9 {
		t.Errorf("签名计数器 = %d，期望 9", updated.SignCount)
	}
	if !updated.BackupState {
		t.Error("备份状态未更新")
	}
	if !updated.UserVerified {
		t.Error("用户验证标志应为锁存状态，不该被改回假")
	}
	if updated.LastUsedAt == nil {
		t.Error("最近使用时间未写入")
	}
	if updated.Name != "笔记本" {
		t.Errorf("名称 = %q，期望保持不变", updated.Name)
	}
}

// TestMergeCredential_未注册 断言校验通过的凭据不在列表里时报错。
func TestMergeCredential_未注册(t *testing.T) {
	verified := &webauthn.Credential{ID: []byte{0xff}}
	if _, err := mergeCredential(nil, verified); err == nil {
		t.Fatal("期望报错，实际成功")
	}
}

// TestBeginRegister_选项 断言注册选项的形状：可发现凭据、排除已注册凭据。
func TestBeginRegister_选项(t *testing.T) {
	svc, err := NewPasskeyService("localhost", "谛听", "http://localhost:9191")
	if err != nil {
		t.Fatalf("NewPasskeyService 返回错误：%v", err)
	}

	existing := []PasskeyCredential{
		{
			ID:           "a",
			CredentialID: base64.RawURLEncoding.EncodeToString([]byte{0x01}),
			PublicKey:    base64.RawURLEncoding.EncodeToString([]byte{0x0a}),
		},
	}

	options, session, err := svc.BeginRegister(testUserHandle, "谛听", existing)
	if err != nil {
		t.Fatalf("BeginRegister 返回错误：%v", err)
	}
	if options.RelyingParty.ID != "localhost" {
		t.Errorf("依赖方 ID = %q，期望 localhost", options.RelyingParty.ID)
	}
	if len(options.Challenge) == 0 {
		t.Error("挑战值为空")
	}
	if session.Challenge == "" {
		t.Error("会话挑战值为空")
	}
	if options.User.DisplayName == "" {
		t.Error("用户显示名为空")
	}
	if options.AuthenticatorSelection.ResidentKey != protocol.ResidentKeyRequirementRequired {
		t.Errorf("residentKey = %q，期望 required", options.AuthenticatorSelection.ResidentKey)
	}
	if options.AuthenticatorSelection.RequireResidentKey == nil || !*options.AuthenticatorSelection.RequireResidentKey {
		t.Error("requireResidentKey 应为真")
	}
	if len(options.CredentialExcludeList) != 1 {
		t.Fatalf("排除凭据数 = %d，期望 1", len(options.CredentialExcludeList))
	}
	if !bytes.Equal(options.CredentialExcludeList[0].CredentialID, []byte{0x01}) {
		t.Errorf("排除凭据 = %v，期望 [1]", options.CredentialExcludeList[0].CredentialID)
	}
}

// TestBeginAssertion_选项 断言断言选项携带允许的凭据。
func TestBeginAssertion_选项(t *testing.T) {
	svc, err := NewPasskeyService("localhost", "谛听", "http://localhost:9191")
	if err != nil {
		t.Fatalf("NewPasskeyService 返回错误：%v", err)
	}

	allowed := []PasskeyCredential{
		{
			ID:           "a",
			CredentialID: base64.RawURLEncoding.EncodeToString([]byte{0x01}),
			PublicKey:    base64.RawURLEncoding.EncodeToString([]byte{0x0a}),
		},
	}

	options, session, err := svc.BeginAssertion(testUserHandle, "谛听", allowed)
	if err != nil {
		t.Fatalf("BeginAssertion 返回错误：%v", err)
	}
	if options.RelyingPartyID != "localhost" {
		t.Errorf("依赖方 ID = %q，期望 localhost", options.RelyingPartyID)
	}
	if session.RelyingPartyID != "localhost" {
		t.Errorf("会话依赖方 ID = %q，期望 localhost", session.RelyingPartyID)
	}
	if len(options.AllowedCredentials) != 1 {
		t.Fatalf("允许凭据数 = %d，期望 1", len(options.AllowedCredentials))
	}
	if !bytes.Equal(options.AllowedCredentials[0].CredentialID, []byte{0x01}) {
		t.Errorf("允许凭据 = %v，期望 [1]", options.AllowedCredentials[0].CredentialID)
	}
}

// TestBeginDiscoverableAssertion_选项 断言免密登录时允许凭据留空。
func TestBeginDiscoverableAssertion_选项(t *testing.T) {
	svc, err := NewPasskeyService("localhost", "谛听", "http://localhost:9191")
	if err != nil {
		t.Fatalf("NewPasskeyService 返回错误：%v", err)
	}

	options, _, err := svc.BeginDiscoverableAssertion()
	if err != nil {
		t.Fatalf("BeginDiscoverableAssertion 返回错误：%v", err)
	}
	if len(options.AllowedCredentials) != 0 {
		t.Errorf("允许凭据数 = %d，期望 0（可发现凭据模式）", len(options.AllowedCredentials))
	}
	if options.RelyingPartyID != "localhost" {
		t.Errorf("依赖方 ID = %q，期望 localhost", options.RelyingPartyID)
	}
}
