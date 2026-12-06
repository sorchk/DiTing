package auth

// 本文件实现 Passkey 的 WebAuthn 协议封装：注册挑战、断言挑战、响应校验，
// 以及「存储结构 ↔ WebAuthn 凭据记录」之间的转换。
//
// 设计口径见 docs/superpowers/specs/2026-12-06-diting-passkey-design.md。
// 协议栈为 github.com/go-webauthn/webauthn（PRD 附录 B5 的待裁定项已裁定）。

import (
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
)

// PasskeyService 是 Passkey 协议服务，封装 WebAuthn 的注册与登录仪式。
//
// 它是并发安全的：所有状态（挑战、会话数据）都由调用方负责持久化，
// 服务本身不持有任何可变状态。
type PasskeyService struct {
	web *webauthn.WebAuthn
}

// NewPasskeyService 创建 Passkey 协议服务。
//
// rpID 是依赖方 ID，必须与浏览器地址栏的域名一致（用 IP 访问时浏览器不允许
// 使用 Passkey）；rpName 是展示给用户的依赖方名称；rpOrigin 是允许的来源。
//
// 参数不合法时返回错误（例如 RP ID 不是域名、来源为空），
// 调用方应据此关闭 Passkey 功能而不是让整个服务不可用。
func NewPasskeyService(rpID, rpName, rpOrigin string) (*PasskeyService, error) {
	if rpID == "" {
		return nil, errors.New("WebAuthn 依赖方 ID 未配置")
	}
	if rpOrigin == "" {
		return nil, errors.New("WebAuthn 来源未配置")
	}
	web, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpName,
		RPOrigins:     []string{rpOrigin},
	})
	if err != nil {
		return nil, fmt.Errorf("初始化 WebAuthn 失败：%w", err)
	}
	return &PasskeyService{web: web}, nil
}

// PasskeyRegistrationOptions 是下发给浏览器的注册选项。
//
// 它就是 WebAuthn 的 PublicKeyCredentialCreationOptions，字段与 JSON 形状
// 与规范一致，前端可直接传给 navigator.credentials.create。
type PasskeyRegistrationOptions = protocol.PublicKeyCredentialCreationOptions

// PasskeyAssertionOptions 是下发给浏览器的断言选项。
//
// 它就是 WebAuthn 的 PublicKeyCredentialRequestOptions，前端可直接传给
// navigator.credentials.get。
type PasskeyAssertionOptions = protocol.PublicKeyCredentialRequestOptions

// PasskeySession 是挑战与响应之间传递的会话数据。
//
// 它可以直接 JSON 序列化后存进数据库，验证时原样取回。
type PasskeySession = webauthn.SessionData

// PasskeyAssertionResult 是一次断言校验的结果。
type PasskeyAssertionResult struct {
	// Credential 是校验后的凭据状态（签名计数器、备份状态等已更新）。
	Credential PasskeyCredential
	// CloneSuspected 表示认证器回报的签名计数器没有递增，疑似凭据被克隆。
	CloneSuspected bool
	// UserVerified 表示本次断言是否完成了用户验证（UV 标志）。
	UserVerified bool
}

// passkeyUser 是单用户模式下的 WebAuthn 用户。
//
// 单用户模式没有 users 表，用户句柄是系统自己持有的固定随机值
// （settings.KeyAuthUserHandle），因此这里只需要一组固定字段。
type passkeyUser struct {
	id          []byte
	name        string
	displayName string
	credentials []webauthn.Credential
}

// WebAuthnID 返回用户句柄。
func (u passkeyUser) WebAuthnID() []byte { return u.id }

// WebAuthnName 返回用户名（注册时下发给认证器）。
func (u passkeyUser) WebAuthnName() string { return u.name }

// WebAuthnDisplayName 返回显示名。
func (u passkeyUser) WebAuthnDisplayName() string { return u.displayName }

// WebAuthnCredentials 返回该用户已注册的凭据记录。
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

// BeginRegister 开始注册仪式，返回下发给浏览器的注册选项与会话数据。
//
// existing 是该用户已注册的凭据：它们会作为 excludeCredentials 下发，
// 避免同一个认证器被重复注册。
func (s *PasskeyService) BeginRegister(userHandle []byte, displayName string, existing []PasskeyCredential) (*PasskeyRegistrationOptions, *PasskeySession, error) {
	creds, err := webauthnCredentials(existing)
	if err != nil {
		return nil, nil, err
	}
	user := passkeyUser{
		id:          userHandle,
		name:        displayName,
		displayName: displayName,
		credentials: creds,
	}
	exclusions, err := credentialDescriptors(existing)
	if err != nil {
		return nil, nil, err
	}
	creation, session, err := s.web.BeginRegistration(user,
		webauthn.WithExclusions(exclusions),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("开始 Passkey 注册失败：%w", err)
	}
	return &creation.Response, session, nil
}

// FinishRegister 校验注册响应，并转成可持久化的凭据结构。
//
// raw 是浏览器 PublicKeyCredential.toJSON() 的原始 JSON。
func (s *PasskeyService) FinishRegister(userHandle []byte, name string, session webauthn.SessionData, raw []byte) (PasskeyCredential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		return PasskeyCredential{}, fmt.Errorf("解析 Passkey 注册响应失败：%w", err)
	}
	user := passkeyUser{id: userHandle, name: name, displayName: name}
	cred, err := s.web.CreateCredential(user, session, parsed)
	if err != nil {
		return PasskeyCredential{}, fmt.Errorf("校验 Passkey 注册响应失败：%w", err)
	}
	return newPasskeyCredential(cred, userHandle, name)
}

// BeginAssertion 开始断言仪式（allowCredentials 模式）。
//
// allowed 是允许参与本次断言的凭据；为空表示不允许任何凭据。
func (s *PasskeyService) BeginAssertion(userHandle []byte, displayName string, allowed []PasskeyCredential) (*PasskeyAssertionOptions, *PasskeySession, error) {
	creds, err := webauthnCredentials(allowed)
	if err != nil {
		return nil, nil, err
	}
	descriptors, err := credentialDescriptors(allowed)
	if err != nil {
		return nil, nil, err
	}
	user := passkeyUser{
		id:          userHandle,
		name:        displayName,
		displayName: displayName,
		credentials: creds,
	}
	assertion, session, err := s.web.BeginLogin(user,
		webauthn.WithAllowedCredentials(descriptors),
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("开始 Passkey 断言失败：%w", err)
	}
	return &assertion.Response, session, nil
}

// BeginDiscoverableAssertion 开始断言仪式（可发现凭据模式）。
//
// allowCredentials 留空，浏览器会让用户从本机已注册的 Passkey 里挑一个；
// 服务端在验证阶段按断言返回的凭据 ID 反查。
func (s *PasskeyService) BeginDiscoverableAssertion() (*PasskeyAssertionOptions, *PasskeySession, error) {
	assertion, session, err := s.web.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationPreferred),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("开始 Passkey 免密断言失败：%w", err)
	}
	return &assertion.Response, session, nil
}

// FinishAssertion 校验断言响应（allowCredentials 模式），返回被使用的凭据的最新状态。
//
// creds 是该用户已注册的全部凭据；断言必须落在其中之一。
func (s *PasskeyService) FinishAssertion(userHandle []byte, displayName string, session webauthn.SessionData, creds []PasskeyCredential, raw []byte) (PasskeyAssertionResult, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return PasskeyAssertionResult{}, fmt.Errorf("解析 Passkey 断言响应失败：%w", err)
	}
	webCreds, err := webauthnCredentials(creds)
	if err != nil {
		return PasskeyAssertionResult{}, err
	}
	user := passkeyUser{
		id:          userHandle,
		name:        displayName,
		displayName: displayName,
		credentials: webCreds,
	}
	cred, err := s.web.ValidateLogin(user, session, parsed)
	if err != nil {
		return PasskeyAssertionResult{}, fmt.Errorf("校验 Passkey 断言失败：%w", err)
	}
	updated, err := mergeCredential(creds, cred)
	if err != nil {
		return PasskeyAssertionResult{}, err
	}
	return PasskeyAssertionResult{
		Credential:     updated,
		CloneSuspected: cred.Authenticator.CloneWarning,
		UserVerified:   parsed.Response.AuthenticatorData.Flags.HasUserVerified(),
	}, nil
}

// FinishDiscoverableAssertion 校验可发现凭据的断言响应。
//
// 它按断言返回的凭据 ID 在 creds 中反查对应凭据，再走标准校验流程。
func (s *PasskeyService) FinishDiscoverableAssertion(userHandle []byte, displayName string, session webauthn.SessionData, creds []PasskeyCredential, raw []byte) (PasskeyAssertionResult, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		return PasskeyAssertionResult{}, fmt.Errorf("解析 Passkey 断言响应失败：%w", err)
	}
	webCreds, err := webauthnCredentials(creds)
	if err != nil {
		return PasskeyAssertionResult{}, err
	}
	// 反查：断言里带回了凭据 ID 与用户句柄，据此定位到具体凭据。
	var matched *PasskeyCredential
	for i := range creds {
		decoded, err := base64.RawURLEncoding.DecodeString(creds[i].CredentialID)
		if err != nil {
			continue
		}
		if len(decoded) == len(parsed.RawID) && string(decoded) == string(parsed.RawID) {
			matched = &creds[i]
			break
		}
	}
	if matched == nil {
		return PasskeyAssertionResult{}, errors.New("该 Passkey 未在本机注册")
	}
	user := passkeyUser{
		id:          userHandle,
		name:        displayName,
		displayName: displayName,
		credentials: webCreds,
	}
	cred, err := s.web.ValidateDiscoverableLogin(
		func(rawID, handle []byte) (webauthn.User, error) { return user, nil },
		session, parsed,
	)
	if err != nil {
		return PasskeyAssertionResult{}, fmt.Errorf("校验 Passkey 免密断言失败：%w", err)
	}
	updated, err := mergeCredential(creds, cred)
	if err != nil {
		return PasskeyAssertionResult{}, err
	}
	return PasskeyAssertionResult{
		Credential:     updated,
		CloneSuspected: cred.Authenticator.CloneWarning,
		UserVerified:   parsed.Response.AuthenticatorData.Flags.HasUserVerified(),
	}, nil
}

// newPasskeyCredential 把 WebAuthn 凭据记录转成存储结构。
func newPasskeyCredential(cred *webauthn.Credential, userHandle []byte, name string) (PasskeyCredential, error) {
	if len(cred.ID) == 0 {
		return PasskeyCredential{}, errors.New("认证器未返回凭据 ID")
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	aaguid := ""
	if len(cred.Authenticator.AAGUID) == 16 {
		aaguid = uuid.UUID(cred.Authenticator.AAGUID).String()
	}
	return PasskeyCredential{
		ID:             uuid.NewString(),
		CredentialID:   base64.RawURLEncoding.EncodeToString(cred.ID),
		UserHandle:     base64.RawURLEncoding.EncodeToString(userHandle),
		PublicKey:      base64.RawURLEncoding.EncodeToString(cred.PublicKey),
		Algorithm:      int(cred.Attestation.PublicKeyAlgorithm),
		AAGUID:         aaguid,
		SignCount:      int64(cred.Authenticator.SignCount),
		Transports:     transports,
		Name:           name,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		LastUsedAt:     nil,
		BackupEligible: cred.Flags.BackupEligible,
		BackupState:    cred.Flags.BackupState,
		UserVerified:   cred.Flags.UserVerified,
	}, nil
}

// mergeCredential 把校验后的凭据状态合并回存储列表中的对应条目。
//
// 合并内容：签名计数器、备份状态、最近使用时间。
// 其余字段（名称、创建时间等）保持用户设置的值不变。
func mergeCredential(creds []PasskeyCredential, verified *webauthn.Credential) (PasskeyCredential, error) {
	for i := range creds {
		raw, err := base64.RawURLEncoding.DecodeString(creds[i].CredentialID)
		if err != nil {
			continue
		}
		if len(raw) != len(verified.ID) || string(raw) != string(verified.ID) {
			continue
		}
		updated := creds[i]
		updated.SignCount = int64(verified.Authenticator.SignCount)
		updated.BackupState = verified.Flags.BackupState
		// UV 标志按规范是「latched」的：一旦为真就不再变回假。
		if verified.Flags.UserVerified {
			updated.UserVerified = true
		}
		now := time.Now().UTC().Format(time.RFC3339)
		updated.LastUsedAt = &now
		return updated, nil
	}
	return PasskeyCredential{}, errors.New("校验通过的凭据不在已注册列表中")
}

// webauthnCredentials 把存储的凭据列表还原成 WebAuthn 凭据记录列表。
func webauthnCredentials(list []PasskeyCredential) ([]webauthn.Credential, error) {
	out := make([]webauthn.Credential, 0, len(list))
	for _, item := range list {
		cred, err := webauthnCredential(item)
		if err != nil {
			return nil, err
		}
		out = append(out, cred)
	}
	return out, nil
}

// webauthnCredential 把单条存储凭据还原成 WebAuthn 凭据记录。
func webauthnCredential(item PasskeyCredential) (webauthn.Credential, error) {
	id, err := base64.RawURLEncoding.DecodeString(item.CredentialID)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("凭据 %s 的 ID 格式不正确：%w", item.ID, err)
	}
	publicKey, err := base64.RawURLEncoding.DecodeString(item.PublicKey)
	if err != nil {
		return webauthn.Credential{}, fmt.Errorf("凭据 %s 的公钥格式不正确：%w", item.ID, err)
	}
	transports := make([]protocol.AuthenticatorTransport, 0, len(item.Transports))
	for _, t := range item.Transports {
		transports = append(transports, protocol.AuthenticatorTransport(t))
	}
	var aaguid []byte
	if item.AAGUID != "" {
		if parsed, err := uuid.Parse(item.AAGUID); err == nil {
			aaguid = parsed[:]
		}
	}
	return webauthn.Credential{
		ID:        id,
		PublicKey: publicKey,
		Transport: transports,
		Flags: webauthn.CredentialFlags{
			UserPresent:    true,
			UserVerified:   item.UserVerified,
			BackupEligible: item.BackupEligible,
			BackupState:    item.BackupState,
		},
		Authenticator: webauthn.Authenticator{
			AAGUID:    aaguid,
			SignCount: uint32(item.SignCount),
		},
	}, nil
}

// credentialDescriptors 把存储的凭据列表转成 allowCredentials / excludeCredentials 用的描述符。
func credentialDescriptors(list []PasskeyCredential) ([]protocol.CredentialDescriptor, error) {
	out := make([]protocol.CredentialDescriptor, 0, len(list))
	for _, item := range list {
		id, err := base64.RawURLEncoding.DecodeString(item.CredentialID)
		if err != nil {
			return nil, fmt.Errorf("凭据 %s 的 ID 格式不正确：%w", item.ID, err)
		}
		out = append(out, protocol.CredentialDescriptor{
			Type:         protocol.PublicKeyCredentialType,
			CredentialID: id,
		})
	}
	return out, nil
}

// PasskeyCloneSuspected 判断签名计数器是否提示凭据可能被克隆。
//
// 规则与 WebAuthn 规范 §7.2 第 17 步一致：新的计数器不大于旧的即视为疑似克隆。
// 但两个值都是 0 时说明该认证器不支持计数器，不作判断。
func PasskeyCloneSuspected(prev, next int64) bool {
	if prev == 0 && next == 0 {
		return false
	}
	return next <= prev
}
