// Package audit 负责写入审计日志。
//
// 审计表结构见设计文档 §6.1：action 记录动作名，detail 以 JSONB 保存附加信息。
package audit

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 审计动作常量（设计文档 §7 的动作清单）。
//
// MCP 相关动作统一采用设计文档 §7 的下划线拼写（mcp.token_create /
// mcp.token_revoke / mcp.tool_call），避免同一语义出现两套动作名。
const (
	// 认证类动作。
	ActionLogin               = "auth.login"
	ActionLogout              = "auth.logout"
	ActionOTPEnable           = "auth.otp_enable"
	ActionOTPDisable          = "auth.otp_disable"
	ActionPasskeyRegister     = "auth.passkey_register"
	ActionPasskeyDelete       = "auth.passkey_delete"
	ActionPasskeyCloneSuspect = "auth.passkey_clone_suspected"
	ActionRecoveryUsed        = "auth.recovery_used"
	ActionRecoveryRegenerate  = "auth.recovery_regenerate"
	ActionPasswordChange      = "auth.password_change"
	ActionProfileUpdate       = "auth.profile_update"

	// 用户管理动作。
	ActionUserCreate           = "user.create"
	ActionUserUpdate           = "user.update"
	ActionUserPasswordReset    = "user.password_reset"
	ActionUserPasswordResetCLI = "user.password_reset_cli"

	// 设置类动作。
	ActionSettingsUpdate = "settings.update"
	ActionSettingsTest   = "settings.test"

	// MCP 动作。
	ActionMCPTokenCreate = "mcp.token_create"
	ActionMCPTokenRevoke = "mcp.token_revoke"
	ActionMCPToolCall    = "mcp.tool_call"

	// ETL 动作。
	ActionETLSyncStart       = "etl.sync_start"
	ActionETLSyncEnd         = "etl.sync_end"
	ActionETLSyncFailed      = "etl.sync_failed"
	ActionETLImportStart     = "etl.import_start"
	ActionETLImportEnd       = "etl.import_end"
	ActionETLImportFailed    = "etl.import_failed"
	ActionETLRecordWithdrawn = "etl.record_withdrawn"
	ActionETLRecordRekey     = "etl.record_rekey"
	ActionETLRecordMerge     = "etl.record_merge"
)

// Event 是一条审计事件。
type Event struct {
	// Username 是触发事件的用户名。
	//
	// 单用户模式下系统只有一个用户（默认 DiTing）：用户操作写 DiTing，
	// 系统触发（定时同步、CLI、迁移）留空即可，写入时统一记成 "system"。
	// audit_logs.username 列是 NOT NULL，因此代码里显式赋值，不依赖列默认值。
	Username string
	// MCPTokenID 是触发事件时使用的 MCP 令牌（可为空）。
	MCPTokenID *uuid.UUID
	// Action 是动作名，取值见本包的 Action* 常量。
	Action string
	// Detail 是附加信息，以 JSONB 形式入库。
	Detail map[string]any
	// IP 是来源 IP，非法或空值写 NULL。
	IP string
}

// systemUsername 是系统触发事件的审计主体名。
const systemUsername = "system"

// Recorder 写入审计日志。
type Recorder struct {
	pool *pgxpool.Pool
}

// New 建立审计记录器。
func New(pool *pgxpool.Pool) *Recorder {
	return &Recorder{pool: pool}
}

// Write 写入一条审计记录。
//
// detail 为空时写入空 JSON 对象；IP 非法时写 NULL；
// Username 为空时按系统触发处理，记成 "system"。
func (r *Recorder) Write(ctx context.Context, e Event) error {
	if r == nil || r.pool == nil {
		return errors.New("审计记录器未配置数据库连接池")
	}
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("审计动作不能为空")
	}

	detail := e.Detail
	if detail == nil {
		detail = map[string]any{}
	}

	username := strings.TrimSpace(e.Username)
	if username == "" {
		username = systemUsername
	}

	const q = `INSERT INTO audit_logs (username, mcp_token_id, action, detail, ip)
	           VALUES ($1, $2, $3, $4::jsonb, $5)`
	if _, err := r.pool.Exec(ctx, q, username, e.MCPTokenID, e.Action, detail, parseIP(e.IP)); err != nil {
		return fmt.Errorf("写入审计日志失败：%w", err)
	}
	return nil
}

// parseIP 把字符串转成 netip.Addr；非法值返回零值地址（写入 NULL）。
func parseIP(raw string) netip.Addr {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}
	}
	return addr
}
