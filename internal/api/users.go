package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// userRecord 是 users 表的一行。
type userRecord struct {
	ID                 uuid.UUID
	Username           string
	DisplayName        *string
	Email              *string
	PasswordHash       string
	Role               string
	IsActive           bool
	MustChangePassword bool
	OTPEnabled         bool
	LastLoginAt        *time.Time
	CreatedAt          time.Time
}

// userView 是对外返回的用户信息。
type userView struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name"`
	Email              string     `json:"email"`
	Role               string     `json:"role"`
	IsActive           bool       `json:"is_active"`
	MustChangePassword bool       `json:"must_change_password"`
	OTPEnabled         bool       `json:"otp_enabled"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	CreatedAt          time.Time  `json:"created_at"`
}

// newUserView 把数据库记录转成对外视图。
func newUserView(u userRecord) userView {
	view := userView{
		ID:                 u.ID.String(),
		Username:           u.Username,
		Role:               u.Role,
		IsActive:           u.IsActive,
		MustChangePassword: u.MustChangePassword,
		OTPEnabled:         u.OTPEnabled,
		LastLoginAt:        u.LastLoginAt,
		CreatedAt:          u.CreatedAt,
	}
	if u.DisplayName != nil {
		view.DisplayName = *u.DisplayName
	}
	if u.Email != nil {
		view.Email = *u.Email
	}
	return view
}

// userColumns 是读取用户的列清单。
const userColumns = `id, username, display_name, email, password_hash, role, is_active,
	                      must_change_password, otp_enabled, last_login_at, created_at`

// scanUser 从一行结果里读出用户记录。
func scanUser(row pgx.Row) (userRecord, error) {
	var u userRecord
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash,
		&u.Role, &u.IsActive, &u.MustChangePassword, &u.OTPEnabled, &u.LastLoginAt, &u.CreatedAt)
	return u, err
}

// loadUserCtx 按 ID 读取用户。
func (s *server) loadUserCtx(ctx context.Context, id uuid.UUID) (userRecord, error) {
	const q = `SELECT ` + userColumns + ` FROM users WHERE id = $1`
	u, err := scanUser(s.deps.Pool.QueryRow(ctx, q, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return userRecord{}, pgx.ErrNoRows
	}
	if err != nil {
		return userRecord{}, fmt.Errorf("查询用户失败：%w", err)
	}
	return u, nil
}

// findUserByUsername 按用户名读取用户；不存在时返回 pgx.ErrNoRows。
func (s *server) findUserByUsername(ctx context.Context, username string) (userRecord, error) {
	const q = `SELECT ` + userColumns + ` FROM users WHERE username = $1`
	u, err := scanUser(s.deps.Pool.QueryRow(ctx, q, username))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return userRecord{}, pgx.ErrNoRows
		}
		return userRecord{}, fmt.Errorf("查询用户失败：%w", err)
	}
	return u, nil
}

// listUsers 列出全部用户。
func (s *server) listUsers(ctx context.Context) ([]userRecord, error) {
	const q = `SELECT ` + userColumns + ` FROM users ORDER BY created_at, id`
	rows, err := s.deps.Pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("查询用户列表失败：%w", err)
	}
	defer rows.Close()

	var out []userRecord
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, fmt.Errorf("读取用户失败：%w", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取用户列表失败：%w", err)
	}
	return out, nil
}
