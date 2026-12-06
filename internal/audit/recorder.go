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
	ActionETLRecordWithdrawn = "etl.record_withdrawn"
	ActionETLRecordRekey     = "etl.record_rekey"
	ActionETLRecordMerge     = "etl.record_merge"

	// 导出动作。
	ActionExportRun      = "export.run"
	ActionExportTemplate = "export.template_update"
)

// Event 是一条审计事件。
//
// 单用户模式下没有 users 表，审计记录改为记用户名：
// 用户操作写 "DiTing"，系统触发（CLI、定时任务、迁移）留空即写 "system"。
type Event struct {
	// Username 是触发事件的用户名；为空时按 "system" 入库。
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

// Recorder 写入审计日志。
type Recorder struct {
	pool *pgxpool.Pool
}

// New 建立审计记录器。
func New(pool *pgxpool.Pool) *Recorder {
	return &Recorder{pool: pool}
}

// Log 写入一条审计记录。
//
// detail 为空时写入空 JSON 对象；IP 非法时写 NULL；
// Username 为空时按 "system" 入库（系统触发的事件）。
func (r *Recorder) Log(ctx context.Context, ev Event) error {
	if r == nil || r.pool == nil {
		return errors.New("审计记录器未配置数据库连接池")
	}
	if strings.TrimSpace(ev.Action) == "" {
		return errors.New("审计动作不能为空")
	}

	detail := ev.Detail
	if detail == nil {
		detail = map[string]any{}
	}

	username := ev.Username
	if username == "" {
		username = "system"
	}

	const q = `INSERT INTO audit_logs (username, mcp_token_id, action, detail, ip)
	           VALUES ($1, $2, $3, $4::jsonb, $5)`
	if _, err := r.pool.Exec(ctx, q, username, ev.MCPTokenID, ev.Action, detail, parseIP(ev.IP)); err != nil {
		return fmt.Errorf("写入审计日志失败：%w", err)
	}
	return nil
}

// Write 写入一条审计记录。
//
// 这是 Log 的别名，保留是为了兼容既有调用点。
func (r *Recorder) Write(ctx context.Context, e Event) error {
	return r.Log(ctx, e)
}

// parseIP 把字符串转成 netip.Addr；非法值返回零值地址（写入 NULL）。
func parseIP(raw string) netip.Addr {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}
	}
	return addr
}
