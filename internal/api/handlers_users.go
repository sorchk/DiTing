package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
)

// createUserRequest 是创建用户的请求。
type createUserRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Role        string `json:"role"`
}

// updateUserRequest 是修改用户的请求；字段用指针区分「未提供」与「置空」。
type updateUserRequest struct {
	DisplayName *string `json:"display_name"`
	Email       *string `json:"email"`
	Role        *string `json:"role"`
	IsActive    *bool   `json:"is_active"`
}

// handleListUsers 列出全部用户（仅 admin）。
func (s *server) handleListUsers(c *gin.Context) {
	users, err := s.listUsers(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户列表失败")
		return
	}

	items := make([]userView, 0, len(users))
	for _, u := range users {
		items = append(items, newUserView(u))
	}
	c.JSON(http.StatusOK, gin.H{"items": items})
}

// handleCreateUser 创建用户（仅 admin）。
func (s *server) handleCreateUser(c *gin.Context) {
	var req createUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	if code, msg, ok := validateUsernamePassword(req.Username, req.Password); !ok {
		respondError(c, http.StatusBadRequest, code, msg)
		return
	}

	role := strings.TrimSpace(req.Role)
	if role == "" {
		role = roleUser
	}
	if !isValidRole(role) {
		respondError(c, http.StatusBadRequest, codeInvalidRole, "角色只能是 admin 或 user")
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "密码哈希失败")
		return
	}

	ctx := c.Request.Context()
	const q = `INSERT INTO users (username, display_name, email, password_hash, role, is_active)
	           VALUES ($1, $2, $3, $4, $5, TRUE)
	        RETURNING id, created_at`
	var (
		newID     uuid.UUID
		createdAt time.Time
	)
	err = s.deps.Pool.QueryRow(ctx, q,
		req.Username,
		nullableString(req.DisplayName),
		nullableString(req.Email),
		hash,
		role,
	).Scan(&newID, &createdAt)
	if err != nil {
		if isUniqueViolation(err) {
			respondError(c, http.StatusConflict, codeUserExists, "用户名已存在")
			return
		}
		respondError(c, http.StatusInternalServerError, codeInternal, "创建用户失败")
		return
	}

	user := userRecord{
		ID:           newID,
		Username:     req.Username,
		PasswordHash: hash,
		Role:         role,
		IsActive:     true,
		CreatedAt:    createdAt,
	}
	if req.DisplayName != "" {
		user.DisplayName = &req.DisplayName
	}
	if req.Email != "" {
		user.Email = &req.Email
	}

	actor := currentUserOf(c)
	var actorID *uuid.UUID
	if actor != nil {
		actorID = &actor.ID
	}
	s.writeAudit(c, audit.Event{
		UserID: actorID,
		Action: audit.ActionUserCreate,
		Detail: map[string]any{
			"target_user_id": newID.String(),
			"username":       req.Username,
			"role":           role,
		},
		IP: s.clientIP(c),
	})

	c.JSON(http.StatusCreated, newUserView(user))
}

// handleUpdateUser 修改用户（仅 admin）。
//
// 禁用用户时撤销其全部会话。
func (s *server) handleUpdateUser(c *gin.Context) {
	rawID := c.Param("id")
	id, err := uuid.Parse(rawID)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "用户 ID 格式不正确")
		return
	}

	var req updateUserRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	if req.Role != nil {
		role := strings.TrimSpace(*req.Role)
		if !isValidRole(role) {
			respondError(c, http.StatusBadRequest, codeInvalidRole, "角色只能是 admin 或 user")
			return
		}
		req.Role = &role
	}

	ctx := c.Request.Context()
	if _, err := s.loadUserCtx(ctx, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			respondError(c, http.StatusNotFound, codeUserNotFound, "用户不存在")
			return
		}
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}

	sets := make([]string, 0, 4)
	args := make([]any, 0, 6)
	args = append(args, id)

	if req.DisplayName != nil {
		args = append(args, nullableString(*req.DisplayName))
		sets = append(sets, fmt.Sprintf("display_name = $%d", len(args)))
	}
	if req.Email != nil {
		args = append(args, nullableString(*req.Email))
		sets = append(sets, fmt.Sprintf("email = $%d", len(args)))
	}
	if req.Role != nil {
		args = append(args, *req.Role)
		sets = append(sets, fmt.Sprintf("role = $%d", len(args)))
	}
	if req.IsActive != nil {
		args = append(args, *req.IsActive)
		sets = append(sets, fmt.Sprintf("is_active = $%d", len(args)))
	}

	if len(sets) > 0 {
		args = append(args, time.Now())
		sets = append(sets, fmt.Sprintf("updated_at = $%d", len(args)))
		q := fmt.Sprintf("UPDATE users SET %s WHERE id = $1", strings.Join(sets, ", "))
		if _, err := s.deps.Pool.Exec(ctx, q, args...); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "更新用户失败")
			return
		}
	}

	// 禁用用户时撤销其全部会话、未消费 challenge 与 MCP 令牌。
	if req.IsActive != nil && !*req.IsActive {
		if err := s.revokeAllForUser(ctx, id); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "撤销用户会话失败")
			return
		}
	}

	updated, err := s.loadUserCtx(ctx, id)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询用户失败")
		return
	}

	actor := currentUserOf(c)
	var actorID *uuid.UUID
	if actor != nil {
		actorID = &actor.ID
	}
	detail := map[string]any{"target_user_id": id.String()}
	if req.DisplayName != nil {
		detail["display_name"] = *req.DisplayName
	}
	if req.Email != nil {
		detail["email"] = *req.Email
	}
	if req.Role != nil {
		detail["role"] = *req.Role
	}
	if req.IsActive != nil {
		detail["is_active"] = *req.IsActive
	}
	s.writeAudit(c, audit.Event{
		UserID: actorID,
		Action: audit.ActionUserUpdate,
		Detail: detail,
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, newUserView(updated))
}

// isValidRole 判断角色是否合法。
func isValidRole(role string) bool {
	return role == roleAdmin || role == roleUser
}

// isUniqueViolation 判断错误是否为唯一约束冲突（PostgreSQL 错误码 23505）。
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}
