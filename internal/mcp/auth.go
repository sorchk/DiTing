package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DBTokenVerifier 基于 mcp_tokens 表校验令牌。
type DBTokenVerifier struct {
	pool *pgxpool.Pool
}

// NewDBTokenVerifier 构造基于数据库的令牌校验器。
func NewDBTokenVerifier(pool *pgxpool.Pool) *DBTokenVerifier {
	return &DBTokenVerifier{pool: pool}
}

// HashToken 计算令牌明文的 SHA-256 十六进制摘要。
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Verify 校验令牌。
//
// 无效、已吊销、已过期三种情况统一返回 ErrInvalidToken，不向外区分原因。
func (v *DBTokenVerifier) Verify(ctx context.Context, token string) (*TokenInfo, error) {
	if token == "" {
		return nil, ErrInvalidToken
	}
	var (
		id        uuid.UUID
		name      string
		createdBy uuid.UUID
	)
	err := v.pool.QueryRow(ctx,
		`SELECT id, name, created_by FROM mcp_tokens
		  WHERE token_hash = $1
		    AND revoked_at IS NULL
		    AND (expires_at IS NULL OR expires_at > NOW())`,
		HashToken(token)).Scan(&id, &name, &createdBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, fmt.Errorf("校验令牌失败：%w", err)
	}

	// 更新最后使用时间（失败不影响本次调用）。
	if _, err := v.pool.Exec(ctx,
		`UPDATE mcp_tokens SET last_used_at = NOW() WHERE id = $1`, id); err != nil {
		return nil, fmt.Errorf("更新令牌使用时间失败：%w", err)
	}
	return &TokenInfo{ID: id, Name: name, CreatedBy: createdBy}, nil
}
