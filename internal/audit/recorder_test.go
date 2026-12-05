package audit_test

import (
	"context"
	"encoding/json"
	"testing"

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
//
// 单用户模式下审计记录不再带用户外键，测试也不依赖 users 表
// （users 表最终会被删除）。
func TestRecorder_WriteStoresRow(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{
		Username: "DiTing",
		Action:   audit.ActionLogin,
		Detail:   map[string]any{"failed": true, "username": "DiTing"},
		IP:       "192.0.2.30",
	}); err != nil {
		t.Fatalf("Write 返回错误：%v", err)
	}

	var (
		gotUsername string
		gotAction   string
		gotDetail   []byte
		gotIP       string
		detailType  string
	)
	err := pool.QueryRow(ctx,
		`SELECT username, action, detail, host(ip), jsonb_typeof(detail) FROM audit_logs WHERE action = $1`,
		audit.ActionLogin,
	).Scan(&gotUsername, &gotAction, &gotDetail, &gotIP, &detailType)
	if err != nil {
		t.Fatalf("查询审计记录失败：%v", err)
	}
	if gotUsername != "DiTing" {
		t.Errorf("username = %q，期望 %q", gotUsername, "DiTing")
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
	if detail["username"] != "DiTing" {
		t.Errorf("detail[username] = %v，期望 DiTing", detail["username"])
	}
}

// TestRecorder_WriteWritesUsername 断言 username 列的取值口径：
// 用户操作写当前用户名（DiTing），系统触发（不填 Username）写 'system'，
// 两者都不写空串。
func TestRecorder_WriteWritesUsername(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{
		Username: "DiTing",
		Action:   audit.ActionLogin,
	}); err != nil {
		t.Fatalf("写入用户操作审计失败：%v", err)
	}
	if err := rec.Write(ctx, audit.Event{
		Action: audit.ActionETLSyncStart,
	}); err != nil {
		t.Fatalf("写入系统触发审计失败：%v", err)
	}

	var gotUser string
	if err := pool.QueryRow(ctx,
		`SELECT username FROM audit_logs WHERE action = $1`, audit.ActionLogin).Scan(&gotUser); err != nil {
		t.Fatalf("查询用户操作审计记录失败：%v", err)
	}
	if gotUser != "DiTing" {
		t.Errorf("用户操作的 username = %q，期望 %q", gotUser, "DiTing")
	}

	var gotSystem string
	if err := pool.QueryRow(ctx,
		`SELECT username FROM audit_logs WHERE action = $1`, audit.ActionETLSyncStart).Scan(&gotSystem); err != nil {
		t.Fatalf("查询系统触发审计记录失败：%v", err)
	}
	if gotSystem != "system" {
		t.Errorf("系统触发的 username = %q，期望 %q", gotSystem, "system")
	}
}

// TestRecorder_WriteWithoutUserIDColumn 断言审计写入不再引用 audit_logs.user_id 列。
//
// 该列在收尾迁移里会被物理删除，因此这里先在测试 schema 里把它删掉，
// 写入仍必须成功（说明 INSERT 语句里已无 user_id）。
func TestRecorder_WriteWithoutUserIDColumn(t *testing.T) {
	pool := newTestPool(t)
	ctx := context.Background()

	if _, err := pool.Exec(ctx, `ALTER TABLE audit_logs DROP COLUMN IF EXISTS user_id`); err != nil {
		t.Fatalf("删除 user_id 列失败：%v", err)
	}

	rec := audit.New(pool)
	if err := rec.Write(ctx, audit.Event{
		Username: "DiTing",
		Action:   audit.ActionLogout,
	}); err != nil {
		t.Fatalf("Write 返回错误：%v", err)
	}

	var gotUsername string
	if err := pool.QueryRow(ctx,
		`SELECT username FROM audit_logs WHERE action = $1`, audit.ActionLogout).Scan(&gotUsername); err != nil {
		t.Fatalf("查询审计记录失败：%v", err)
	}
	if gotUsername != "DiTing" {
		t.Errorf("username = %q，期望 %q", gotUsername, "DiTing")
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
