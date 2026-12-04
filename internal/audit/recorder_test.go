package audit_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newTestPool 建立隔离的测试 schema 并执行迁移。
func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("执行迁移失败：%v", err)
	}
	return pool
}

// TestRecorder_WriteStoresRow 断言审计事件落库，且 detail 是 JSONB。
func TestRecorder_WriteStoresRow(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	userID := uuid.New()
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id, username, password_hash, role, is_active) VALUES ($1, 'auditor', 'x', 'user', TRUE)`,
		userID); err != nil {
		t.Fatalf("插入测试用户失败：%v", err)
	}

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{
		UserID: &userID,
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": true, "username": "auditor"},
		IP:     "192.0.2.30",
	}); err != nil {
		t.Fatalf("Write 返回错误：%v", err)
	}

	var (
		gotUserID  uuid.UUID
		gotAction  string
		gotDetail  []byte
		gotIP      string
		detailType string
	)
	err := pool.QueryRow(ctx,
		`SELECT user_id, action, detail, host(ip), jsonb_typeof(detail) FROM audit_logs WHERE action = $1`,
		audit.ActionLogin,
	).Scan(&gotUserID, &gotAction, &gotDetail, &gotIP, &detailType)
	if err != nil {
		t.Fatalf("查询审计记录失败：%v", err)
	}
	if gotUserID != userID {
		t.Errorf("user_id = %s，期望 %s", gotUserID, userID)
	}
	if gotAction != audit.ActionLogin {
		t.Errorf("action = %q，期望 %q", gotAction, audit.ActionLogin)
	}
	if gotIP != "192.0.2.30" {
		t.Errorf("ip = %q，期望 %q", gotIP, "192.0.2.30")
	}
	if detailType != "object" {
		t.Errorf("detail 的 JSON 类型 = %q，期望 object", detailType)
	}

	var detail map[string]any
	if err := json.Unmarshal(gotDetail, &detail); err != nil {
		t.Fatalf("detail 不是合法 JSON：%v", err)
	}
	if detail["failed"] != true {
		t.Errorf("detail[failed] = %v，期望 true", detail["failed"])
	}
	if detail["username"] != "auditor" {
		t.Errorf("detail[username] = %v，期望 auditor", detail["username"])
	}
}

// TestRecorder_WriteEmptyDetail 断言 detail 为空时写入空 JSON 对象而不是 NULL。
func TestRecorder_WriteEmptyDetail(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{Action: audit.ActionLogout}); err != nil {
		t.Fatalf("Write 返回错误：%v", err)
	}

	var (
		gotDetail  []byte
		detailType string
		gotIP      *string
	)
	err := pool.QueryRow(ctx,
		`SELECT detail, jsonb_typeof(detail), ip FROM audit_logs WHERE action = $1`,
		audit.ActionLogout,
	).Scan(&gotDetail, &detailType, &gotIP)
	if err != nil {
		t.Fatalf("查询审计记录失败：%v", err)
	}
	if detailType != "object" {
		t.Errorf("detail 的 JSON 类型 = %q，期望 object", detailType)
	}
	if string(gotDetail) != "{}" {
		t.Errorf("detail = %s，期望 {}", gotDetail)
	}
	if gotIP != nil {
		t.Errorf("ip = %v，期望 NULL", *gotIP)
	}
}

// TestRecorder_WriteInvalidIP 断言非法 IP 不会被写坏（落 NULL 而不是报错）。
func TestRecorder_WriteInvalidIP(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionLogin,
		Detail: map[string]any{"failed": true},
		IP:     "not-an-ip",
	}); err != nil {
		t.Fatalf("Write 返回错误：%v", err)
	}

	var gotIP *string
	if err := pool.QueryRow(ctx, `SELECT ip FROM audit_logs WHERE action = $1`, audit.ActionLogin).Scan(&gotIP); err != nil {
		t.Fatalf("查询审计记录失败：%v", err)
	}
	if gotIP != nil {
		t.Errorf("ip = %v，期望 NULL", *gotIP)
	}
}

// TestRecorder_ActionConstants 断言审计 action 常量覆盖设计文档 §7 的全部取值。
func TestRecorder_ActionConstants(t *testing.T) {
	want := []string{
		"auth.login",
		"auth.logout",
		"auth.otp_enable",
		"auth.otp_disable",
		"auth.passkey_register",
		"auth.passkey_delete",
		"auth.passkey_clone_suspected",
		"auth.recovery_used",
		"auth.recovery_regenerate",
		"auth.password_change",
		"auth.profile_update",
		"user.create",
		"user.update",
		"user.password_reset",
		"user.password_reset_cli",
		"settings.update",
		"settings.test",
		"mcp.token.create",
		"mcp.token.delete",
		"mcp.token_create",
		"mcp.token_revoke",
		"mcp.tool_call",
		"etl.sync_start",
		"etl.sync_end",
		"etl.sync_failed",
		"etl.record_withdrawn",
		"etl.record_rekey",
		"etl.record_merge",
	}

	got := map[string]bool{
		audit.ActionLogin:                true,
		audit.ActionLogout:               true,
		audit.ActionOTPEnable:            true,
		audit.ActionOTPDisable:           true,
		audit.ActionPasskeyRegister:      true,
		audit.ActionPasskeyDelete:        true,
		audit.ActionPasskeyCloneSuspect:  true,
		audit.ActionRecoveryUsed:         true,
		audit.ActionRecoveryRegenerate:   true,
		audit.ActionPasswordChange:       true,
		audit.ActionProfileUpdate:        true,
		audit.ActionUserCreate:           true,
		audit.ActionUserUpdate:           true,
		audit.ActionUserPasswordReset:    true,
		audit.ActionUserPasswordResetCLI: true,
		audit.ActionSettingsUpdate:       true,
		audit.ActionSettingsTest:         true,
		audit.ActionMCPTokenCreate:       true,
		audit.ActionMCPTokenDelete:       true,
		audit.ActionMCPTokenCreateLegacy: true,
		audit.ActionMCPTokenRevoke:       true,
		audit.ActionMCPToolCall:          true,
		audit.ActionETLSyncStart:         true,
		audit.ActionETLSyncEnd:           true,
		audit.ActionETLSyncFailed:        true,
		audit.ActionETLRecordWithdrawn:   true,
		audit.ActionETLRecordRekey:       true,
		audit.ActionETLRecordMerge:       true,
	}

	for _, action := range want {
		if !got[action] {
			t.Errorf("缺少审计 action 常量 %q", action)
		}
	}
}
