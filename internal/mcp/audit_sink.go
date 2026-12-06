package mcp

import (
	"context"

	"github.com/diting/diting/internal/audit"
)

// recorderSink 把 internal/audit.Recorder 适配成 MCP 的 AuditSink。
//
// MCP 侧的审计事件 Detail 是字符串，审计表的 detail 是 JSONB；
// 这里统一包成 {"detail": "..."}，保证 JSONB 里始终是对象。
type recorderSink struct {
	recorder *audit.Recorder
}

// NewAuditSink 构造基于审计记录器的 MCP 审计出口。
//
// recorder 为 nil 时返回 nil，调用方需自行判断（此时不写审计）。
func NewAuditSink(recorder *audit.Recorder) AuditSink {
	if recorder == nil {
		return nil
	}
	return &recorderSink{recorder: recorder}
}

// Write 写一条 MCP 审计事件。
//
// detail 里带上耗时与结果数：M2 验收要求「工具调用审计可查到令牌与耗时」，
// 令牌由 mcp_token_id 列承载，耗时放在 JSONB 的 duration_ms。
func (s *recorderSink) Write(ctx context.Context, ev AuditEvent) error {
	detail := map[string]any{}
	if ev.Detail != "" {
		detail["detail"] = ev.Detail
	}
	if ev.Duration > 0 {
		detail["duration_ms"] = ev.Duration.Milliseconds()
	}
	if ev.ResultCount > 0 {
		detail["result_count"] = ev.ResultCount
	}
	if ev.Degraded {
		detail["degraded"] = true
		if ev.DegradedReason != "" {
			detail["degraded_reason"] = ev.DegradedReason
		}
	}
	return s.recorder.Write(ctx, audit.Event{
		Username:   ev.Username,
		MCPTokenID: ev.MCPTokenID,
		Action:     ev.Action,
		Detail:     detail,
		IP:         ev.IP,
	})
}
