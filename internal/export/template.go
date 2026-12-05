package export

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrTemplateNotFound 模板不存在。
var ErrTemplateNotFound = errors.New("导出模板不存在")

// ErrTemplateNameTaken 模板名重复（export_templates.name 唯一约束）。
var ErrTemplateNameTaken = errors.New("导出模板名称已存在")

// Template 是一个字段映射模板（存 export_templates 表）。
//
// FieldMapping 保存原始 JSON：既可以是对象（列顺序按目标列名排序），
// 也可以是数组（显式列顺序）。解析见 ParseMapping。
type Template struct {
	ID           uuid.UUID       `json:"id"`
	Name         string          `json:"name"`
	Format       string          `json:"format"`
	FieldMapping json.RawMessage `json:"field_mapping"`
	CreatedBy    *uuid.UUID      `json:"created_by"`
	CreatedAt    time.Time       `json:"created_at"`
	UpdatedAt    time.Time       `json:"updated_at"`
}

// Columns 解析模板的字段映射。
func (t Template) Columns() ([]Column, error) {
	return ParseMapping(t.FieldMapping)
}

// Store 是导出模板的存储。
type Store struct {
	pool *pgxpool.Pool
}

// NewStore 构造模板存储。
func NewStore(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

// List 列出全部模板（按名称排序）。
func (s *Store) List(ctx context.Context) ([]Template, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, format, field_mapping, created_by, created_at, updated_at
	                                  FROM export_templates
	                                 ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("查询导出模板失败：%w", err)
	}
	defer rows.Close()
	out := make([]Template, 0, 8)
	for rows.Next() {
		t, err := scanTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("查询导出模板失败：%w", err)
	}
	return out, nil
}

// Get 取单个模板。
func (s *Store) Get(ctx context.Context, id uuid.UUID) (Template, error) {
	row := s.pool.QueryRow(ctx, `SELECT id, name, format, field_mapping, created_by, created_at, updated_at
	                                 FROM export_templates WHERE id = $1`, id)
	t, err := scanTemplate(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return Template{}, ErrTemplateNotFound
	}
	if err != nil {
		return Template{}, err
	}
	return t, nil
}

// Create 新建模板。
func (s *Store) Create(ctx context.Context, name, format string, mapping json.RawMessage, createdBy *uuid.UUID) (Template, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Template{}, errors.New("模板名称不能为空")
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = FormatCSV
	}
	if format != FormatCSV && format != FormatXLSX {
		return Template{}, fmt.Errorf("不支持的导出格式 %q", format)
	}
	if _, err := ParseMapping(mapping); err != nil {
		return Template{}, err
	}

	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `INSERT INTO export_templates (name, format, field_mapping, created_by)
	                              VALUES ($1, $2, $3::jsonb, $4)
	                            RETURNING id`,
		name, format, mapping, createdBy).Scan(&id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return Template{}, ErrTemplateNameTaken
		}
		return Template{}, fmt.Errorf("保存导出模板失败：%w", err)
	}
	return s.Get(ctx, id)
}

// Delete 删除模板。
func (s *Store) Delete(ctx context.Context, id uuid.UUID) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM export_templates WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("删除导出模板失败：%w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrTemplateNotFound
	}
	return nil
}

// scanner 是 scanTemplate 接受的行读取接口（pgx.Row 与 pgx.Rows 都满足）。
type scanner interface {
	Scan(dest ...any) error
}

// scanTemplate 读取一行模板记录。
func scanTemplate(row scanner) (Template, error) {
	var (
		t       Template
		mapping []byte
	)
	if err := row.Scan(&t.ID, &t.Name, &t.Format, &mapping, &t.CreatedBy, &t.CreatedAt, &t.UpdatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Template{}, err
		}
		return Template{}, fmt.Errorf("读取导出模板失败：%w", err)
	}
	t.FieldMapping = json.RawMessage(mapping)
	return t, nil
}
