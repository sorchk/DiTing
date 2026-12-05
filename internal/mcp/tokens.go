package mcp

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TokenPrefix 是所有令牌明文的前缀。
//
// 带上可识别前缀有两个好处：日志与配置里一眼能看出这是谛听令牌（便于泄露排查），
// 以及日后做密钥扫描时可以被规则命中。
const TokenPrefix = "dtk_"

// tokenEntropyBytes 是令牌明文的随机部分字节数（256 位）。
const tokenEntropyBytes = 32

// tokenPrefixLength 是入库的明文前缀长度（用于界面识别，不足以还原令牌）。
const tokenPrefixLength = 12

// GenerateToken 生成一个令牌明文及其散列。
//
// 明文只在这里出现一次：库里只存 SHA-256 摘要与可公开的前缀。
func GenerateToken() (plaintext, hash string, err error) {
	raw := make([]byte, tokenEntropyBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("生成令牌随机数失败：%w", err)
	}
	plaintext = TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	return plaintext, HashToken(plaintext), nil
}

// CreateToken 为指定用户创建一条 MCP 访问令牌，返回明文（此后不可再获取）。
//
// createdBy 必须是已存在的用户（外键约束）；令牌默认长期有效，
// 需要过期时间时由调用方另行设置（M1 未开放该参数）。
func CreateToken(ctx context.Context, pool *pgxpool.Pool, name string, createdBy uuid.UUID) (string, uuid.UUID, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", uuid.Nil, errors.New("令牌名称不能为空")
	}
	if pool == nil {
		return "", uuid.Nil, errors.New("未配置数据库连接池")
	}

	plaintext, hash, err := GenerateToken()
	if err != nil {
		return "", uuid.Nil, err
	}

	prefix := plaintext
	if len(prefix) > tokenPrefixLength {
		prefix = prefix[:tokenPrefixLength]
	}

	var id uuid.UUID
	err = pool.QueryRow(ctx,
		`INSERT INTO mcp_tokens (name, token_prefix, token_hash, created_by)
		 VALUES ($1, $2, $3, $4)
		 RETURNING id`,
		name, prefix, hash, createdBy).Scan(&id)
	if err != nil {
		return "", uuid.Nil, fmt.Errorf("写入令牌失败：%w", err)
	}
	return plaintext, id, nil
}

// RevokeToken 吊销一条令牌。
//
// 吊销后该令牌立即失效（校验时 revoked_at IS NULL 才通过）。
// 重复吊销不算错误：界面上「吊销」是幂等操作。
func RevokeToken(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID) error {
	if pool == nil {
		return errors.New("未配置数据库连接池")
	}
	tag, err := pool.Exec(ctx,
		`UPDATE mcp_tokens SET revoked_at = NOW() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return fmt.Errorf("吊销令牌失败：%w", err)
	}
	if tag.RowsAffected() == 0 {
		// 行不存在或已吊销：都视为「已经是吊销状态」，不报错。
		return nil
	}
	return nil
}

// TokenSummary 是令牌的公开信息（不含任何可用于认证的内容）。
type TokenSummary struct {
	ID        uuid.UUID
	Name      string
	Prefix    string
	CreatedBy uuid.UUID
	// CreatorName 是创建者的用户名；创建者已被删除时为空。
	CreatorName string
	LastUsedAt  *string
	RevokedAt   *string
	CreatedAt   string
}

// ListTokens 列出全部令牌（含已吊销），按创建时间倒序。
func ListTokens(ctx context.Context, pool *pgxpool.Pool) ([]TokenSummary, error) {
	rows, err := pool.Query(ctx,
		`SELECT t.id, t.name, t.token_prefix, t.created_by,
		        u.username,
		        to_char(t.last_used_at, 'YYYY-MM-DD HH24:MI:SS'),
		        to_char(t.revoked_at, 'YYYY-MM-DD HH24:MI:SS'),
		        to_char(t.created_at, 'YYYY-MM-DD HH24:MI:SS')
		   FROM mcp_tokens t
		   LEFT JOIN users u ON u.id = t.created_by
		  ORDER BY t.created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("读取令牌列表失败：%w", err)
	}
	defer rows.Close()

	var out []TokenSummary
	for rows.Next() {
		var t TokenSummary
		if err := rows.Scan(&t.ID, &t.Name, &t.Prefix, &t.CreatedBy, &t.CreatorName,
			&t.LastUsedAt, &t.RevokedAt, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("读取令牌列表失败：%w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取令牌列表失败：%w", err)
	}
	return out, nil
}
