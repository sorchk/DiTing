// 本文件实现审计日志只读查询接口 GET /api/v1/audit-logs（设计文档 §9，D15）。
//
// 语义：按用户 / 动作 / 时间 / MCP 令牌过滤，分页返回。
// **只读**：本接口不提供写入、修改、删除审计记录的路径——
// 审计记录只能由业务动作产生，管理员也不能删（否则审计失去意义）。
package api

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
)

// auditLogView 是单条审计记录的对外视图（snake_case）。
type auditLogView struct {
	// ID 是审计记录主键。
	ID int64 `json:"id"`
	// UserID 是操作用户 ID（用户被删除后为 null）。
	UserID *string `json:"user_id"`
	// Username 是操作用户名。
	Username string `json:"username"`
	// MCPTokenID 是使用的 MCP 令牌 ID。
	MCPTokenID *string `json:"mcp_token_id"`
	// TokenName 是 MCP 令牌名称。
	TokenName string `json:"token_name"`
	// Action 是动作名。
	Action string `json:"action"`
	// Detail 是附加信息。
	Detail map[string]any `json:"detail"`
	// IP 是来源 IP。
	IP string `json:"ip"`
	// CreatedAt 是发生时间。
	CreatedAt string `json:"created_at"`
}

// auditLogsResponse 是 GET /audit-logs 的响应体。
type auditLogsResponse struct {
	// Items 是当前页的审计记录。
	Items []auditLogView `json:"items"`
	// Total 是符合条件的总条数。
	Total int64 `json:"total"`
	// Page 是当前页码。
	Page int `json:"page"`
	// PageSize 是每页条数。
	PageSize int `json:"page_size"`
}

// 审计查询参数名（与前端 lib/types.ts 约定一致）。
const (
	auditParamUserID     = "user_id"
	auditParamMCPTokenID = "mcp_token_id"
	auditParamAction     = "action"
	auditParamFrom       = "from"
	auditParamTo         = "to"
	auditParamPage       = "page"
	auditParamPageSize   = "page_size"
)

// handleListAuditLogs 分页查询审计日志（仅 admin，只读）。
func (s *server) handleListAuditLogs(c *gin.Context) {
	q := audit.Query{}

	if raw := strings.TrimSpace(c.Query(auditParamUserID)); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "用户 ID 格式不正确")
			return
		}
		q.UserID = &id
	}

	if raw := strings.TrimSpace(c.Query(auditParamMCPTokenID)); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "MCP 令牌 ID 格式不正确")
			return
		}
		q.MCPTokenID = &id
	}

	q.Action = strings.TrimSpace(c.Query(auditParamAction))

	if raw := strings.TrimSpace(c.Query(auditParamFrom)); raw != "" {
		t, err := parseAuditTime(raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "起始时间格式不正确（用 RFC3339）")
			return
		}
		q.From = &t
	}
	if raw := strings.TrimSpace(c.Query(auditParamTo)); raw != "" {
		t, err := parseAuditTime(raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, "结束时间格式不正确（用 RFC3339）")
			return
		}
		q.To = &t
	}

	page, err := parsePositiveInt(c.Query(auditParamPage), 1)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "页码格式不正确")
		return
	}
	q.Page = page

	pageSize, err := parsePositiveInt(c.Query(auditParamPageSize), 0)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "每页条数格式不正确")
		return
	}
	q.PageSize = pageSize

	result, err := audit.QueryLogs(c.Request.Context(), s.deps.Pool, q)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询审计日志失败")
		return
	}

	items := make([]auditLogView, 0, len(result.Items))
	for _, entry := range result.Items {
		items = append(items, newAuditLogView(entry))
	}
	c.JSON(http.StatusOK, auditLogsResponse{
		Items:    items,
		Total:    result.Total,
		Page:     result.Page,
		PageSize: result.PageSize,
	})
}

// newAuditLogView 把内部结构转成对外视图。
func newAuditLogView(entry audit.Entry) auditLogView {
	view := auditLogView{
		ID:        entry.ID,
		Username:  entry.Username,
		TokenName: entry.TokenName,
		Action:    entry.Action,
		Detail:    entry.Detail,
		IP:        entry.IP,
		CreatedAt: entry.CreatedAt.UTC().Format(time.RFC3339),
	}
	if entry.Detail == nil {
		view.Detail = map[string]any{}
	}
	if entry.UserID != nil {
		v := entry.UserID.String()
		view.UserID = &v
	}
	if entry.MCPTokenID != nil {
		v := entry.MCPTokenID.String()
		view.MCPTokenID = &v
	}
	return view
}

// errInvalidAuditParam 是查询参数非法的哨兵错误。
var errInvalidAuditParam = errors.New("参数格式不正确")

// parseAuditTime 解析 RFC3339 时间；也接受「2026-12-06」这样的日期（按 UTC 当天零点）。
func parseAuditTime(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		return t, nil
	}
	return time.Time{}, errInvalidAuditParam
}

// parsePositiveInt 解析正整数参数；空串返回 fallback。
func parsePositiveInt(raw string, fallback int) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, errInvalidAuditParam
	}
	if n < 0 {
		return 0, errInvalidAuditParam
	}
	return n, nil
}
