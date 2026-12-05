package api

// MCP 令牌管理接口（M1.5-08）：列出、创建与吊销。
//
// 令牌明文只在创建响应里出现一次：库里只存 SHA-256 摘要与可公开的前缀，
// 因此界面必须明确提示「明文只显示这一次」，并让管理员自己复制保存。

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/mcp"
)

// 创建令牌请求。
type createTokenRequest struct {
	Name string `json:"name"`
}

// 令牌视图。
type tokenView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Prefix    string `json:"prefix"`
	Creator   string `json:"creator"`
	LastUsed  string `json:"last_used_at,omitempty"`
	RevokedAt string `json:"revoked_at,omitempty"`
	CreatedAt string `json:"created_at"`
	// Revoked 表示该令牌是否已吊销。
	Revoked bool `json:"revoked"`
}

// 令牌列表响应。
type tokenListResponse struct {
	Items []tokenView `json:"items"`
}

// 创建令牌响应。Token 是明文，只在这里出现一次。
type tokenCreatedResponse struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Token 是令牌明文——此后无法再次查看。
	Token string `json:"token"`
}

// handleListTokens 列出全部 MCP 令牌（仅 admin）。
func (s *server) handleListTokens(c *gin.Context) {
	tokens, err := mcp.ListTokens(c.Request.Context(), s.deps.Pool)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询令牌列表失败")
		return
	}

	items := make([]tokenView, 0, len(tokens))
	for _, t := range tokens {
		items = append(items, newTokenView(t))
	}
	c.JSON(http.StatusOK, tokenListResponse{Items: items})
}

// handleCreateToken 创建 MCP 令牌（仅 admin）。
func (s *server) handleCreateToken(c *gin.Context) {
	var req createTokenRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "令牌名称不能为空")
		return
	}

	user := currentUserOf(c)
	if user == nil {
		respondError(c, http.StatusUnauthorized, codeUnauthorized, "缺少会话")
		return
	}

	plaintext, id, err := mcp.CreateToken(c.Request.Context(), s.deps.Pool, name, user.ID)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "创建令牌失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Action: audit.ActionMCPTokenCreate,
		Detail: map[string]any{"name": name, "token_id": id.String()},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusCreated, tokenCreatedResponse{
		ID:    id.String(),
		Name:  name,
		Token: plaintext,
	})
}

// handleRevokeToken 吊销 MCP 令牌（仅 admin）。
func (s *server) handleRevokeToken(c *gin.Context) {
	id, err := uuid.Parse(strings.TrimSpace(c.Param("id")))
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "令牌编号格式不正确")
		return
	}

	name := s.tokenName(c, id)
	if err := mcp.RevokeToken(c.Request.Context(), s.deps.Pool, id); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "吊销令牌失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Action: audit.ActionMCPTokenRevoke,
		Detail: map[string]any{"name": name, "token_id": id.String()},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"revoked": true})
}

// tokenName 取令牌名称，用于审计详情；取不到时返回空串。
func (s *server) tokenName(c *gin.Context, id uuid.UUID) string {
	tokens, err := mcp.ListTokens(c.Request.Context(), s.deps.Pool)
	if err != nil {
		return ""
	}
	for _, t := range tokens {
		if t.ID == id {
			return t.Name
		}
	}
	return ""
}

// newTokenView 把令牌摘要转成视图。
func newTokenView(t mcp.TokenSummary) tokenView {
	view := tokenView{
		ID:        t.ID.String(),
		Name:      t.Name,
		Prefix:    t.Prefix,
		Creator:   t.CreatorName,
		CreatedAt: t.CreatedAt,
	}
	if t.LastUsedAt != nil {
		view.LastUsed = *t.LastUsedAt
	}
	if t.RevokedAt != nil {
		view.RevokedAt = *t.RevokedAt
		view.Revoked = true
	}
	return view
}
