// 本文件实现合规导出接口（设计文档 §9「M3-03 合规导出」）：
//
//	POST   /api/v1/export                 按筛选条件导出 CSV / Excel
//	GET    /api/v1/export/templates       列出字段映射模板
//	POST   /api/v1/export/templates       新建字段映射模板
//	DELETE /api/v1/export/templates/:id   删除字段映射模板
//
// 语义说明：
//   - 导出的筛选口径与检索一致（同一个 productScope 逻辑），保证「检索得到就能导出」；
//   - 行数上限 50,000（C5）：命中超过上限时明确报错并提示缩小条件，
//     而不是静默截断——合规清单少一段是事故；
//   - 输出是流式的：边读数据库边写响应，不把整份结果拼进内存；
//   - 导出行为写审计日志（谁、什么时候、按什么条件导出了多少行）。
package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/export"
	"github.com/diting/diting/internal/search"
)

// exportRequest 是导出请求体。
type exportRequest struct {
	// SoftwareName 是产品名筛选。
	SoftwareName string `json:"software_name"`
	// Version 是版本筛选。
	Version string `json:"version"`
	// Keyword 是关键字筛选。
	Keyword string `json:"keyword"`
	// Severities 是等级筛选（空表示不限）。
	Severities []string `json:"severities"`
	// PublishedFrom 是发布时间下界（RFC3339）。
	PublishedFrom string `json:"published_from"`
	// PublishedTo 是发布时间上界（RFC3339）。
	PublishedTo string `json:"published_to"`
	// IncludeWithdrawn 是否包含已撤回记录。
	IncludeWithdrawn bool `json:"include_withdrawn"`
	// TemplateID 是字段映射模板 ID（可选）。
	TemplateID *uuid.UUID `json:"template_id"`
	// Format 是输出格式：csv / xlsx。
	Format string `json:"format"`
	// Columns 是直接给出的字段映射（可选，优先于模板）。
	Columns json.RawMessage `json:"columns"`
}

// exportTemplateRequest 是新建字段映射模板的请求体。
type exportTemplateRequest struct {
	// Name 是模板名（唯一）。
	Name string `json:"name"`
	// Format 是默认输出格式。
	Format string `json:"format"`
	// Columns 是字段映射。
	Columns json.RawMessage `json:"columns"`
}

// exportTemplateView 是模板的对外视图。
type exportTemplateView struct {
	// ID 是模板 ID。
	ID uuid.UUID `json:"id"`
	// Name 是模板名。
	Name string `json:"name"`
	// Format 是默认输出格式。
	Format string `json:"format"`
	// FieldMapping 是字段映射原文。
	FieldMapping json.RawMessage `json:"field_mapping"`
	// CreatedAt 是创建时间。
	CreatedAt time.Time `json:"created_at"`
	// UpdatedAt 是更新时间。
	UpdatedAt time.Time `json:"updated_at"`
}

// exportTemplatesResponse 是模板列表响应。
type exportTemplatesResponse struct {
	// Items 是模板列表。
	Items []exportTemplateView `json:"items"`
}

// exportTemplateResponse 是单个模板的响应。
type exportTemplateResponse struct {
	// Template 是模板。
	Template exportTemplateView `json:"template"`
}

// handleExport 按筛选条件导出漏洞清单（仅 admin）。
//
// 响应体就是文件本身（CSV 或 Excel），不是 JSON。
func (s *server) handleExport(c *gin.Context) {
	var req exportRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "导出参数格式不正确")
		return
	}

	svc := s.searchService()
	if svc == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "检索服务不可用")
		return
	}

	cols, format, err := s.resolveExportColumns(c, req.TemplateID, req.Columns, req.Format)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}

	query, err := buildExportQuery(req)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}

	// 命中条数超上限时明确报错，不静默截断：合规清单少一段是事故。
	total, err := svc.ExportCount(c.Request.Context(), query)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "统计导出条数失败："+err.Error())
		return
	}
	if total > int64(search.ExportMaxRows) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			fmt.Sprintf("命中 %d 条，超过单次导出上限 %d 行，请缩小筛选条件分批导出", total, search.ExportMaxRows))
		return
	}

	rows, err := svc.ExportRows(c.Request.Context(), query)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "准备导出数据失败："+err.Error())
		return
	}
	defer rows.Close()

	filename := fmt.Sprintf("diting-export-%s.%s", time.Now().UTC().Format("20060102-150405"), format)
	if format == export.FormatXLSX {
		c.Header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	} else {
		c.Header("Content-Type", "text/csv; charset=utf-8")
	}
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	c.Status(http.StatusOK)

	sink, err := export.NewSink(c.Writer, format)
	if err != nil {
		c.Error(err)
		return
	}
	if err := sink.WriteHeader(cols); err != nil {
		c.Error(err)
		return
	}

	count := 0
	for rows.Next() {
		row, err := search.ScanExportRow(rows)
		if err != nil {
			c.Error(fmt.Errorf("读取导出数据失败：%w", err))
			return
		}
		values := make([]string, 0, len(cols))
		for _, col := range cols {
			values = append(values, export.Value(row, col.Field))
		}
		if err := sink.WriteRow(values); err != nil {
			c.Error(err)
			return
		}
		count++
	}
	if err := rows.Err(); err != nil {
		c.Error(fmt.Errorf("读取导出数据失败：%w", err))
		return
	}
	if err := sink.Close(); err != nil {
		c.Error(err)
		return
	}
	c.Writer.Flush()

	// 导出是敏感操作：谁导了什么、导了多少行，必须可查。
	s.writeAudit(c, audit.Event{
		Username: currentUsernameOf(c),
		Action:   audit.ActionExportRun,
		Detail: map[string]any{
			"format":  format,
			"rows":    count,
			"columns": exportColumnTargets(cols),
			"filters": map[string]any{
				"software_name":     req.SoftwareName,
				"version":           req.Version,
				"keyword":           req.Keyword,
				"severities":        req.Severities,
				"include_withdrawn": req.IncludeWithdrawn,
			},
		},
		IP: s.clientIP(c),
	})
}

// resolveExportColumns 决定导出列与输出格式。
//
// 优先级：请求直接给的 columns > 模板里的 columns > 默认列。
// 格式优先级：请求的 format > 模板的 format > csv。
func (s *server) resolveExportColumns(c *gin.Context, templateID *uuid.UUID, raw json.RawMessage, format string) ([]export.Column, string, error) {
	format = strings.ToLower(strings.TrimSpace(format))

	if len(raw) > 0 && strings.TrimSpace(string(raw)) != "" && strings.TrimSpace(string(raw)) != "null" {
		cols, err := export.ParseMapping(raw)
		if err != nil {
			return nil, "", err
		}
		if format == "" {
			format = export.FormatCSV
		}
		return cols, format, nil
	}

	if templateID != nil {
		tpl, err := s.exportTemplateByID(c, *templateID)
		if err != nil {
			return nil, "", err
		}
		cols, err := tpl.Columns()
		if err != nil {
			return nil, "", err
		}
		if format == "" {
			format = tpl.Format
		}
		if format == "" {
			format = export.FormatCSV
		}
		return cols, format, nil
	}

	if format == "" {
		format = export.FormatCSV
	}
	return export.DefaultColumns(), format, nil
}

// exportTemplateByID 取模板（供导出与模板接口共用）。
func (s *server) exportTemplateByID(c *gin.Context, id uuid.UUID) (export.Template, error) {
	store := s.exportStore()
	if store == nil {
		return export.Template{}, errors.New("导出模板功能不可用")
	}
	tpl, err := store.Get(c.Request.Context(), id)
	if errors.Is(err, export.ErrTemplateNotFound) {
		return export.Template{}, errors.New("导出模板不存在")
	}
	if err != nil {
		return export.Template{}, fmt.Errorf("读取导出模板失败：%w", err)
	}
	return tpl, nil
}

// buildExportQuery 把请求体转成检索层的导出查询条件。
func buildExportQuery(req exportRequest) (search.ExportQuery, error) {
	q := search.ExportQuery{
		SoftwareName:     strings.TrimSpace(req.SoftwareName),
		Version:          strings.TrimSpace(req.Version),
		Keyword:          strings.TrimSpace(req.Keyword),
		IncludeWithdrawn: req.IncludeWithdrawn,
		Limit:            search.ExportMaxRows,
	}

	for _, s := range req.Severities {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		q.Severities = append(q.Severities, s)
	}

	var err error
	if q.PublishedFrom, err = parseExportTime(req.PublishedFrom); err != nil {
		return q, errors.New("published_from 时间格式不正确")
	}
	if q.PublishedTo, err = parseExportTime(req.PublishedTo); err != nil {
		return q, errors.New("published_to 时间格式不正确")
	}
	if q.PublishedFrom != nil && q.PublishedTo != nil && q.PublishedFrom.After(*q.PublishedTo) {
		return q, errors.New("published_from 不能晚于 published_to")
	}
	return q, nil
}

// parseExportTime 解析时间参数（RFC3339 或 "2006-01-02"）。
func parseExportTime(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, raw); err == nil {
			utc := t.UTC()
			return &utc, nil
		}
	}
	return nil, errors.New("时间格式不正确")
}

// exportColumnTargets 取列名列表（用于审计详情）。
func exportColumnTargets(cols []export.Column) []string {
	out := make([]string, 0, len(cols))
	for _, c := range cols {
		out = append(out, c.Target)
	}
	return out
}

// handleListExportTemplates 列出字段映射模板（仅 admin）。
func (s *server) handleListExportTemplates(c *gin.Context) {
	store := s.exportStore()
	if store == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "导出模板功能不可用")
		return
	}
	tpls, err := store.List(c.Request.Context())
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询导出模板失败")
		return
	}
	items := make([]exportTemplateView, 0, len(tpls))
	for _, t := range tpls {
		items = append(items, newExportTemplateView(t))
	}
	c.JSON(http.StatusOK, exportTemplatesResponse{Items: items})
}

// handleCreateExportTemplate 新建字段映射模板（仅 admin）。
func (s *server) handleCreateExportTemplate(c *gin.Context) {
	var req exportTemplateRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "模板参数格式不正确")
		return
	}
	store := s.exportStore()
	if store == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "导出模板功能不可用")
		return
	}

	tpl, err := store.Create(c.Request.Context(), req.Name, req.Format, req.Columns)
	if errors.Is(err, export.ErrTemplateNameTaken) {
		respondError(c, http.StatusConflict, codeInvalidRequest, "模板名称已存在")
		return
	}
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}

	s.writeAudit(c, audit.Event{
		Username: currentUsernameOf(c),
		Action:   audit.ActionExportTemplate,
		Detail: map[string]any{
			"op":      "create",
			"id":      tpl.ID.String(),
			"name":    tpl.Name,
			"format":  tpl.Format,
			"columns": exportColumnTargets(mustExportColumns(tpl)),
		},
		IP: s.clientIP(c),
	})
	c.JSON(http.StatusCreated, exportTemplateResponse{Template: newExportTemplateView(tpl)})
}

// handleDeleteExportTemplate 删除字段映射模板（仅 admin）。
func (s *server) handleDeleteExportTemplate(c *gin.Context) {
	id, err := uuid.Parse(strings.TrimSpace(c.Param("id")))
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "模板 ID 不合法")
		return
	}
	store := s.exportStore()
	if store == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "导出模板功能不可用")
		return
	}
	if err := store.Delete(c.Request.Context(), id); err != nil {
		if errors.Is(err, export.ErrTemplateNotFound) {
			respondError(c, http.StatusNotFound, codeInvalidRequest, "导出模板不存在")
			return
		}
		respondError(c, http.StatusInternalServerError, codeInternal, "删除导出模板失败")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: currentUsernameOf(c),
		Action:   audit.ActionExportTemplate,
		Detail: map[string]any{
			"op": "delete",
			"id": id.String(),
		},
		IP: s.clientIP(c),
	})
	c.Status(http.StatusNoContent)
}

// newExportTemplateView 把内部模板结构转成对外视图。
func newExportTemplateView(t export.Template) exportTemplateView {
	return exportTemplateView{
		ID:           t.ID,
		Name:         t.Name,
		Format:       t.Format,
		FieldMapping: t.FieldMapping,
		CreatedAt:    t.CreatedAt,
		UpdatedAt:    t.UpdatedAt,
	}
}

// mustExportColumns 解析模板列（失败时返回空切片，仅用于审计详情）。
func mustExportColumns(t export.Template) []export.Column {
	cols, err := t.Columns()
	if err != nil {
		return nil
	}
	return cols
}

// exportStore 取导出模板存储（未配置时返回 nil）。
func (s *server) exportStore() *export.Store {
	return s.deps.ExportStore
}
