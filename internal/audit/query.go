package audit

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Query 是审计日志的只读查询条件（设计 §9 审计接口 D15）。
//
// 所有字段都是可选的：零值表示不过滤。
type Query struct {
	// UserID 按操作用户过滤。
	UserID *uuid.UUID
	// MCPTokenID 按使用的 MCP 令牌过滤。
	MCPTokenID *uuid.UUID
	// Action 按动作名过滤（精确匹配，如 auth.login）。
	Action string
	// From / To 按时间范围过滤，闭区间 [From, To]；只有一端时按开区间处理。
	From *time.Time
	To   *time.Time
	// Page 是页码，从 1 开始；<=0 时按 1 处理。
	Page int
	// PageSize 是每页条数；<=0 时用 defaultQueryPageSize，超过上限时截断。
	PageSize int
}

// defaultQueryPageSize 是默认每页条数。
const defaultQueryPageSize = 50

// maxQueryPageSize 是每页条数上限。
const maxQueryPageSize = 200

// Entry 是一条审计记录（联表后的展示视图）。
type Entry struct {
	// ID 是审计记录主键。
	ID int64 `json:"id"`
	// UserID 是操作用户 ID（用户被删除后为 nil）。
	UserID *uuid.UUID `json:"user_id"`
	// Username 是操作用户名（联表得到；用户被删除后为空）。
	Username string `json:"username"`
	// MCPTokenID 是使用的 MCP 令牌 ID（可为空）。
	MCPTokenID *uuid.UUID `json:"mcp_token_id"`
	// TokenName 是 MCP 令牌名称（联表得到）。
	TokenName string `json:"token_name"`
	// Action 是动作名。
	Action string `json:"action"`
	// Detail 是附加信息。
	Detail map[string]any `json:"detail"`
	// IP 是来源 IP（可能为空）。
	IP string `json:"ip"`
	// CreatedAt 是发生时间。
	CreatedAt time.Time `json:"created_at"`
}

// QueryResult 是分页查询结果。
type QueryResult struct {
	// Items 是当前页的记录。
	Items []Entry
	// Total 是符合条件的总条数。
	Total int64
	// Page 是当前页码。
	Page int
	// PageSize 是每页条数。
	PageSize int
}

// QueryLogs 按条件分页查询审计日志。
//
// 只读接口：这里不做任何写操作，用户信息与令牌名称用 LEFT JOIN 带出，
// 用户或令牌被删除后记录仍然可查（对应列留空）。
func QueryLogs(ctx context.Context, pool *pgxpool.Pool, q Query) (QueryResult, error) {
	if pool == nil {
		return QueryResult{}, fmt.Errorf("未配置数据库连接池")
	}

	page := q.Page
	if page <= 0 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize <= 0 {
		pageSize = defaultQueryPageSize
	}
	if pageSize > maxQueryPageSize {
		pageSize = maxQueryPageSize
	}

	// 条件片段与参数分开拼：条件数量随过滤项变化，用占位符编号最安全。
	conditions := make([]string, 0, 4)
	args := make([]any, 0, 6)

	if q.UserID != nil {
		args = append(args, *q.UserID)
		conditions = append(conditions, fmt.Sprintf("a.user_id = $%d", len(args)))
	}
	if q.MCPTokenID != nil {
		args = append(args, *q.MCPTokenID)
		conditions = append(conditions, fmt.Sprintf("a.mcp_token_id = $%d", len(args)))
	}
	if action := strings.TrimSpace(q.Action); action != "" {
		args = append(args, action)
		conditions = append(conditions, fmt.Sprintf("a.action = $%d", len(args)))
	}
	if q.From != nil {
		args = append(args, *q.From)
		conditions = append(conditions, fmt.Sprintf("a.created_at >= $%d", len(args)))
	}
	if q.To != nil {
		args = append(args, *q.To)
		conditions = append(conditions, fmt.Sprintf("a.created_at <= $%d", len(args)))
	}

	where := ""
	if len(conditions) > 0 {
		where = " WHERE " + strings.Join(conditions, " AND ")
	}

	var total int64
	countSQL := `SELECT count(*) FROM audit_logs a` + where
	if err := pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return QueryResult{}, fmt.Errorf("统计审计日志失败：%w", err)
	}

	listSQL := `
		SELECT a.id,
		       a.user_id,
		       COALESCE(u.username, ''),
		       a.mcp_token_id,
		       COALESCE(t.name, ''),
		       a.action,
		       a.detail,
		       COALESCE(host(a.ip), ''),
		       a.created_at
		  FROM audit_logs a
		  LEFT JOIN users u ON u.id = a.user_id
		  LEFT JOIN mcp_tokens t ON t.id = a.mcp_token_id` + where + `
		 ORDER BY a.created_at DESC, a.id DESC
		 LIMIT $` + fmt.Sprint(len(args)+1) + ` OFFSET $` + fmt.Sprint(len(args)+2)

	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)

	rows, err := pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return QueryResult{}, fmt.Errorf("查询审计日志失败：%w", err)
	}
	defer rows.Close()

	items := make([]Entry, 0, pageSize)
	for rows.Next() {
		var item Entry
		if err := rows.Scan(&item.ID, &item.UserID, &item.Username,
			&item.MCPTokenID, &item.TokenName, &item.Action,
			&item.Detail, &item.IP, &item.CreatedAt); err != nil {
			return QueryResult{}, fmt.Errorf("查询审计日志失败：%w", err)
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, fmt.Errorf("查询审计日志失败：%w", err)
	}

	return QueryResult{Items: items, Total: total, Page: page, PageSize: pageSize}, nil
}
