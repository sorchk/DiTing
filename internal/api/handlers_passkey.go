// 本文件实现 Passkey（M1.5-02 / M1.5-03 / M1.5-04）的接口：
// 注册、列表、删除，以及两种登录用法——免密登录（可发现凭据）与作为第二因子登录。
//
// 设计口径见 docs/superpowers/specs/2026-12-06-diting-passkey-design.md。
//
// 关键约定：
//   - 凭据列表存在 system_settings 的 auth.passkeys 键下（JSON 数组）；
//   - WebAuthn 的挑战数据（SessionData）存在 auth_challenges.state 里，
//     挑战本身 5 分钟有效、一次性消费；
//   - 单用户模式下只有一个身份，用户句柄固定存在 auth.user_handle。
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/settings"
)

// newPasskeyService 按配置构造 Passkey 协议服务。
//
// 构造失败不阻塞服务启动：返回 nil，Passkey 相关接口统一返回 503，
// /auth/passkey/status 会说明原因。常见原因是 WEBAUTHN_RP_ID 配成了 IP——
// 浏览器的 WebAuthn 要求 RP ID 必须是域名。
func newPasskeyService(cfg *config.Config) *auth.PasskeyService {
	if cfg == nil {
		return nil
	}
	svc, err := auth.NewPasskeyService(cfg.WebAuthnRPID, cfg.WebAuthnRPName, cfg.WebAuthnRPOrigin)
	if err != nil {
		return nil
	}
	return svc
}

// Passkey 相关的挑战类型（auth_challenges.kind）。
const (
	// challengeKindPasskeyRegister 是「注册一个新 Passkey」的挑战。
	challengeKindPasskeyRegister = "passkey_register"
	// challengeKindPasskeyDelete 是「删除 Passkey 前的再认证」的挑战。
	challengeKindPasskeyDelete = "passkey_delete"
)

// Passkey 挑战的用途（auth_challenges.state.mode）。
const (
	// passkeyModeRegister 表示该挑战用于注册新凭据。
	passkeyModeRegister = "register"
	// passkeyModeFactor 表示该挑战用于「密码 + Passkey」的第二因子登录。
	passkeyModeFactor = "factor"
	// passkeyModeDiscoverable 表示该挑战用于免密登录（可发现凭据）。
	passkeyModeDiscoverable = "discoverable"
	// passkeyModeReauth 表示该挑战用于删除凭据前的再认证。
	passkeyModeReauth = "reauth"
)

// passkeyChallengeState 是 Passkey 挑战的上下文，序列化后存进
// auth_challenges.state 列。
type passkeyChallengeState struct {
	// Mode 是挑战的用途，见上面的 passkeyMode* 常量。
	Mode string `json:"mode"`
	// Session 是 WebAuthn 的会话数据（挑战值、允许的凭据、过期时间等）。
	Session auth.PasskeySession `json:"session"`
	// LoginChallengeID 是第二因子场景下原始的登录挑战 ID。
	//
	// Passkey 校验通过后要把这个挑战一并消费掉，否则它还能被用来走
	// 验证码或恢复码登录，等于绕过 Passkey。
	LoginChallengeID string `json:"login_challenge_id,omitempty"`
	// PasskeyID 是删除流程中待删除的凭据 ID。
	PasskeyID string `json:"passkey_id,omitempty"`
	// Name 是注册时用户给凭据起的名字。
	Name string `json:"name,omitempty"`
}

// passkeyOptionsRequest 是生成 Passkey 挑战的请求体。
type passkeyOptionsRequest struct {
	// ChallengeID 是登录第一步签发的二次因子挑战。
	//
	// 为空表示免密登录（可发现凭据）；非空表示「密码 + Passkey」的第二因子。
	ChallengeID string `json:"challenge_id"`
}

// passkeyVerifyRequest 是提交 Passkey 响应的请求体。
type passkeyVerifyRequest struct {
	// ChallengeID 是服务端签发的 Passkey 挑战 ID。
	ChallengeID string `json:"challenge_id"`
	// Credential 是浏览器返回的原始 PublicKeyCredential JSON。
	Credential json.RawMessage `json:"credential"`
}

// passkeyRegisterRequest 是注册 Passkey 的请求体。
type passkeyRegisterRequest struct {
	// Name 是凭据的名字，例如「MacBook Pro」。
	Name string `json:"name"`
}

// passkeyReauthRequest 是删除前再认证的请求体。
type passkeyReauthRequest struct {
	// PasskeyID 是要用哪个凭据做再认证。
	PasskeyID string `json:"passkey_id"`
}

// passkeyDeleteRequest 是删除 Passkey 的请求体。
type passkeyDeleteRequest struct {
	// Password 是当前密码：删除凭据属于「改自己的门锁」，光有会话不够。
	Password string `json:"password"`
	// ChallengeID 是再认证挑战的 ID。
	ChallengeID string `json:"challenge_id"`
	// Credential 是浏览器返回的原始 PublicKeyCredential JSON。
	Credential json.RawMessage `json:"credential"`
}

// passkeyView 是返回给前端的凭据视图。
type passkeyView struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	CreatedAt      string   `json:"created_at"`
	LastUsedAt     *string  `json:"last_used_at"`
	Transports     []string `json:"transports"`
	AAGUID         string   `json:"aaguid"`
	BackupEligible bool     `json:"backup_eligible"`
	BackupState    bool     `json:"backup_state"`
}

// handlePasskeyStatus 返回当前服务端是否可用 Passkey。
//
// 这个接口不需要登录：登录页要据此决定是否显示「使用 Passkey 登录」按钮。
// 不可用的常见原因是 WEBAUTHN_RP_ID 配成了 IP——浏览器要求 RP ID 必须是域名。
func (s *server) handlePasskeyStatus(c *gin.Context) {
	rpID := ""
	if s.deps.Cfg != nil {
		rpID = s.deps.Cfg.WebAuthnRPID
	}
	available := s.passkeys != nil
	reason := ""
	if !available {
		reason = "服务端未启用 Passkey：WEBAUTHN_RP_ID 必须是域名（不能用 IP 访问）"
	}
	c.JSON(http.StatusOK, gin.H{
		"available": available,
		"rp_id":     rpID,
		"reason":    reason,
	})
}

// handleListPasskeys 列出已注册的 Passkey。
func (s *server) handleListPasskeys(c *gin.Context) {
	list, err := auth.LoadPasskeys(c.Request.Context(), s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	views := make([]passkeyView, 0, len(list))
	for _, item := range list {
		views = append(views, newPasskeyView(item))
	}
	c.JSON(http.StatusOK, gin.H{"passkeys": views})
}

// handlePasskeyRegisterOptions 生成注册挑战。
func (s *server) handlePasskeyRegisterOptions(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	var req passkeyRegisterRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	existing, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}

	creation, session, err := s.passkeys.BeginRegister(userHandle, displayName, existing)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "生成注册挑战失败："+err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = defaultPasskeyName(len(existing))
	}

	state := passkeyChallengeState{
		Mode:    passkeyModeRegister,
		Session: *session,
		Name:    name,
	}
	challengeID, err := s.createPasskeyChallenge(ctx, challengeKindPasskeyRegister, s.clientIP(c), state)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建注册挑战失败")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"public_key":   creation,
	})
}

// handlePasskeyRegisterVerify 校验注册响应并保存凭据。
func (s *server) handlePasskeyRegisterVerify(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	var req passkeyVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	if len(req.Credential) == 0 {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "缺少认证器响应")
		return
	}

	ctx := c.Request.Context()
	state, ok := s.loadPasskeyChallenge(c, req.ChallengeID, challengeKindPasskeyRegister)
	if !ok {
		return
	}
	if state.Mode != passkeyModeRegister {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选操作不匹配")
		return
	}

	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	credential, err := s.passkeys.FinishRegister(userHandle, displayName, state.Session, req.Credential)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidSecondFactor, "Passkey 注册校验失败："+err.Error())
		return
	}
	credential.Name = state.Name

	list, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	list = append(list, credential)
	if err := auth.SavePasskeys(ctx, s.deps.Settings, list); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "保存 Passkey 失败")
		return
	}

	if !s.consumeChallenge(ctx, state.challengeID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionPasskeyRegister,
		Detail: map[string]any{
			"passkey_id": credential.ID,
			"name":       credential.Name,
		},
		IP: s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{
		"ok":      true,
		"passkey": newPasskeyView(credential),
	})
}

// handlePasskeyReauthOptions 生成删除前的再认证挑战。
//
// 挑战只允许目标凭据参与，避免用一个「别的」Passkey 顶替。
func (s *server) handlePasskeyReauthOptions(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	var req passkeyReauthRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	list, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	target, found := findPasskeyByID(list, req.PasskeyID)
	if !found {
		respondError(c, http.StatusNotFound, codeNotFound, "Passkey 不存在")
		return
	}

	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	assertion, session, err := s.passkeys.BeginAssertion(userHandle, displayName, []auth.PasskeyCredential{target})
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "生成再认证挑战失败："+err.Error())
		return
	}

	state := passkeyChallengeState{
		Mode:      passkeyModeReauth,
		Session:   *session,
		PasskeyID: target.ID,
	}
	challengeID, err := s.createPasskeyChallenge(ctx, challengeKindPasskeyDelete, s.clientIP(c), state)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建再认证挑战失败")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"public_key":   assertion,
	})
}

// handleDeletePasskey 删除一个 Passkey。
//
// 双重确认：当前密码 + 该 Passkey 的一次断言。缺一不可。
func (s *server) handleDeletePasskey(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	id := strings.TrimSpace(c.Param("id"))
	if id == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "缺少 Passkey 标识")
		return
	}

	var req passkeyDeleteRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	ctx := c.Request.Context()
	if !s.verifyCurrentPassword(ctx, req.Password) {
		respondError(c, http.StatusUnauthorized, codeInvalidCredentials, "当前密码不正确")
		return
	}

	state, ok := s.loadPasskeyChallenge(c, req.ChallengeID, challengeKindPasskeyDelete)
	if !ok {
		return
	}
	if state.Mode != passkeyModeReauth || state.PasskeyID != id {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选操作不匹配")
		return
	}

	list, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	target, found := findPasskeyByID(list, id)
	if !found {
		respondError(c, http.StatusNotFound, codeNotFound, "Passkey 不存在")
		return
	}

	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	result, err := s.passkeys.FinishAssertion(userHandle, displayName, state.Session,
		[]auth.PasskeyCredential{target}, req.Credential)
	if err != nil {
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "Passkey 校验失败："+err.Error())
		return
	}
	if result.CloneSuspected {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionPasskeyCloneSuspect,
			Detail:   map[string]any{"passkey_id": id, "stage": "delete"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "该 Passkey 可能已被克隆，请重新注册后再试")
		return
	}

	remaining := make([]auth.PasskeyCredential, 0, len(list))
	for _, item := range list {
		if item.ID == id {
			continue
		}
		remaining = append(remaining, item)
	}
	if err := auth.SavePasskeys(ctx, s.deps.Settings, remaining); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "删除 Passkey 失败")
		return
	}

	if !s.consumeChallenge(ctx, state.challengeID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: usernameOf(c),
		Action:   audit.ActionPasskeyDelete,
		Detail: map[string]any{
			"passkey_id": id,
			"name":       target.Name,
		},
		IP: s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleLoginPasskeyOptions 生成登录用的 Passkey 断言挑战。
//
// 两种模式：
//   - 请求带 challenge_id：第二因子模式，密码已校验通过，需要把这次断言
//     与那个登录挑战绑定；
//   - 请求不带 challenge_id：免密模式，allowCredentials 留空，
//     由浏览器让用户从本机的可发现凭据里挑一个。
func (s *server) handleLoginPasskeyOptions(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	var req passkeyOptionsRequest
	_ = c.ShouldBindJSON(&req)

	ctx := c.Request.Context()
	initialized, err := s.isInitialized(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取初始化状态失败")
		return
	}
	if !initialized {
		respondError(c, http.StatusNotFound, codeNotInitialized, "系统尚未初始化")
		return
	}

	list, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	if len(list) == 0 {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "尚未注册任何 Passkey")
		return
	}

	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	state := passkeyChallengeState{}
	var assertion *auth.PasskeyAssertionOptions
	var session *auth.PasskeySession

	if raw := strings.TrimSpace(req.ChallengeID); raw != "" {
		// 第二因子模式：必须挂在一个仍然有效的登录挑战上。
		loginChallenge, ok := s.loadLoginChallenge(c, raw,
			challengeKindLoginOTP, challengeKindLoginRecovery, challengeKindLoginPasskey)
		if !ok {
			return
		}
		assertion, session, err = s.passkeys.BeginAssertion(userHandle, displayName, list)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "生成 Passkey 挑战失败："+err.Error())
			return
		}
		state.Mode = passkeyModeFactor
		state.LoginChallengeID = loginChallenge.ID.String()
	} else {
		assertion, session, err = s.passkeys.BeginDiscoverableAssertion()
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "生成 Passkey 挑战失败："+err.Error())
			return
		}
		state.Mode = passkeyModeDiscoverable
	}
	state.Session = *session

	challengeID, err := s.createPasskeyChallenge(ctx, challengeKindLoginPasskey, s.clientIP(c), state)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建 Passkey 挑战失败")
		return
	}

	c.JSON(http.StatusOK, gin.H{
		"challenge_id": challengeID,
		"public_key":   assertion,
	})
}

// handleLoginPasskeyVerify 校验 Passkey 断言并建立会话。
func (s *server) handleLoginPasskeyVerify(c *gin.Context) {
	if s.passkeys == nil {
		respondError(c, http.StatusServiceUnavailable, codePasskeyUnavailable, "服务端未启用 Passkey")
		return
	}

	var req passkeyVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	if len(req.Credential) == 0 {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "缺少认证器响应")
		return
	}

	ctx := c.Request.Context()
	state, ok := s.loadPasskeyChallenge(c, req.ChallengeID, challengeKindLoginPasskey)
	if !ok {
		return
	}

	list, err := auth.LoadPasskeys(ctx, s.deps.Settings)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取 Passkey 列表失败")
		return
	}
	if len(list) == 0 {
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "尚未注册任何 Passkey")
		return
	}

	userHandle, err := s.loadUserHandle(ctx)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取用户句柄失败")
		return
	}
	displayName := s.currentDisplayName(ctx)

	var result auth.PasskeyAssertionResult
	switch state.Mode {
	case passkeyModeFactor:
		result, err = s.passkeys.FinishAssertion(userHandle, displayName, state.Session, list, req.Credential)
	case passkeyModeDiscoverable:
		result, err = s.passkeys.FinishDiscoverableAssertion(userHandle, displayName, state.Session, list, req.Credential)
	default:
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选操作不匹配")
		return
	}
	if err != nil {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": true, "stage": "passkey", "mode": state.Mode},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "Passkey 校验失败")
		return
	}

	// 免密登录时 Passkey 是唯一的凭据，必须完成用户验证（UV 标志）。
	//
	// 第二因子场景下密码已经校验过，Passkey 只作补充，允许仅用户在场（UP）。
	if state.Mode == passkeyModeDiscoverable && !result.UserVerified {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionLogin,
			Detail:   map[string]any{"failed": true, "stage": "passkey", "reason": "user_verification_required"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "该 Passkey 未完成用户验证，无法单独登录")
		return
	}

	// 签名计数器没有递增：认证器可能被克隆，拒绝登录并留痕。
	if result.CloneSuspected {
		s.writeAudit(c, audit.Event{
			Username: usernameOf(c),
			Action:   audit.ActionPasskeyCloneSuspect,
			Detail:   map[string]any{"passkey_id": result.Credential.ID, "stage": "login"},
			IP:       s.clientIP(c),
		})
		respondError(c, http.StatusUnauthorized, codeInvalidSecondFactor, "该 Passkey 可能已被克隆，请重新注册后再试")
		return
	}

	if err := s.saveUpdatedPasskey(ctx, list, result.Credential); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "更新 Passkey 状态失败")
		return
	}

	// 第二因子模式：原始的登录挑战也要一并消费掉，
	// 否则同一个挑战还能再走一次验证码登录。
	if state.Mode == passkeyModeFactor && state.LoginChallengeID != "" {
		loginID, err := uuid.Parse(state.LoginChallengeID)
		if err != nil {
			respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
			return
		}
		if !s.consumeChallenge(ctx, loginID) {
			respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
			return
		}
	}

	if !s.consumeChallenge(ctx, state.challengeID) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return
	}

	if state.Mode == passkeyModeFactor {
		s.completeLoginStage(c, authLevelPasswordPasskey, "passkey")
		return
	}
	s.completeLoginStage(c, authLevelPasskey, "passkey")
}

// passkeyChallengeRecord 是一条 Passkey 挑战记录。
//
// 内嵌挑战上下文，调用方可以直接读 state.Mode / state.Session 等字段。
type passkeyChallengeRecord struct {
	challengeID uuid.UUID
	passkeyChallengeState
}

// loadPasskeyChallenge 读取并校验一条 Passkey 挑战。
//
// kinds 是这个入口允许的挑战类型：不同入口只接受自己签发的挑战，
// 避免把注册挑战拿来当登录挑战用。
func (s *server) loadPasskeyChallenge(c *gin.Context, rawID string, kinds ...string) (passkeyChallengeRecord, bool) {
	id, err := uuid.Parse(strings.TrimSpace(rawID))
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程标识不正确")
		return passkeyChallengeRecord{}, false
	}

	ctx := c.Request.Context()
	var (
		rec      passkeyChallengeRecord
		kind     string
		expires  time.Time
		consumed *time.Time
		stateRaw []byte
	)
	const q = `SELECT kind, state, expires_at, consumed_at FROM auth_challenges WHERE id = $1`
	err = s.deps.Pool.QueryRow(ctx, q, id).Scan(&kind, &stateRaw, &expires, &consumed)
	if errors.Is(err, pgx.ErrNoRows) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return passkeyChallengeRecord{}, false
	}
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取验证流程失败")
		return passkeyChallengeRecord{}, false
	}
	if consumed != nil {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已失效，请重新登录")
		return passkeyChallengeRecord{}, false
	}
	if time.Now().After(expires) {
		respondError(c, http.StatusUnauthorized, codeChallengeInvalid, "验证流程已过期，请重新登录")
		return passkeyChallengeRecord{}, false
	}
	if !containsFactor(kinds, kind) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "验证流程与所选操作不匹配")
		return passkeyChallengeRecord{}, false
	}
	if len(stateRaw) > 0 {
		if err := json.Unmarshal(stateRaw, &rec.passkeyChallengeState); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "验证流程数据损坏")
			return passkeyChallengeRecord{}, false
		}
	}
	rec.challengeID = id
	return rec, true
}

// createPasskeyChallenge 建立一条 Passkey 挑战，返回挑战 ID。
func (s *server) createPasskeyChallenge(ctx context.Context, kind, ip string, state passkeyChallengeState) (string, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return "", fmt.Errorf("序列化挑战上下文失败：%w", err)
	}
	var id string
	const q = `INSERT INTO auth_challenges (kind, ip, state, expires_at)
	           VALUES ($1, $2, $3, $4)
	           RETURNING id::text`
	if err := s.deps.Pool.QueryRow(ctx, q, kind, nullableIP(ip), raw,
		time.Now().Add(challengeTTL)).Scan(&id); err != nil {
		return "", fmt.Errorf("写入 Passkey 挑战失败：%w", err)
	}
	return id, nil
}

// saveUpdatedPasskey 把校验后的凭据状态写回列表。
func (s *server) saveUpdatedPasskey(ctx context.Context, list []auth.PasskeyCredential, updated auth.PasskeyCredential) error {
	for i := range list {
		if list[i].ID != updated.ID {
			continue
		}
		list[i].SignCount = updated.SignCount
		list[i].BackupState = updated.BackupState
		list[i].UserVerified = updated.UserVerified
		list[i].LastUsedAt = updated.LastUsedAt
		return auth.SavePasskeys(ctx, s.deps.Settings, list)
	}
	return errors.New("待更新的 Passkey 不在列表中")
}

// loadUserHandle 读取 WebAuthn 用户句柄。
func (s *server) loadUserHandle(ctx context.Context) ([]byte, error) {
	if s.deps.Settings == nil {
		return nil, errors.New("设置服务未注入")
	}
	raw, ok, err := s.deps.Settings.GetString(ctx, settings.KeyAuthUserHandle)
	if err != nil {
		return nil, fmt.Errorf("读取用户句柄失败：%w", err)
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, errors.New("用户句柄尚未初始化")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("用户句柄格式不正确：%w", err)
	}
	return decoded, nil
}

// currentDisplayName 返回当前账号的显示名。
func (s *server) currentDisplayName(ctx context.Context) string {
	if s.deps.Settings != nil {
		if name, ok, err := s.deps.Settings.GetString(ctx, settings.KeyAuthUsername); err == nil && ok {
			if trimmed := strings.TrimSpace(name); trimmed != "" {
				return trimmed
			}
		}
	}
	return defaultUsername
}

// findPasskeyByID 在凭据列表里按库内 ID 查找。
func findPasskeyByID(list []auth.PasskeyCredential, id string) (auth.PasskeyCredential, bool) {
	id = strings.TrimSpace(id)
	for _, item := range list {
		if item.ID == id {
			return item, true
		}
	}
	return auth.PasskeyCredential{}, false
}

// newPasskeyView 把凭据转成前端视图。
func newPasskeyView(item auth.PasskeyCredential) passkeyView {
	transports := item.Transports
	if transports == nil {
		transports = []string{}
	}
	return passkeyView{
		ID:             item.ID,
		Name:           item.Name,
		CreatedAt:      item.CreatedAt,
		LastUsedAt:     item.LastUsedAt,
		Transports:     transports,
		AAGUID:         item.AAGUID,
		BackupEligible: item.BackupEligible,
		BackupState:    item.BackupState,
	}
}

// defaultPasskeyName 生成默认的凭据名字。
func defaultPasskeyName(existing int) string {
	return fmt.Sprintf("Passkey %d", existing+1)
}
