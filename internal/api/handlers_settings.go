package api

// 本文件实现系统设置的只读接口。
//
// system_settings 已经升级为承载全部系统状态的通用 KV 表：每个键带名称、
// 说明、类型、分组、敏感标记、只读标记与排序。设置页不再硬编码字段，
// 而是按这里的元数据自动渲染控件，因此后端只提供「读」。
//
// 写入接口（PUT /settings、POST /settings/test）本轮不实现。

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/settings"
)

// settingsItemView 是设置项的对外视图。
//
// 字段名一律 snake_case：前端按这些名字取控件类型与是否脱敏。
type settingsItemView struct {
	Key          string `json:"key"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Group        string `json:"group"`
	ValueType    string `json:"value_type"`
	Value        any    `json:"value"`
	DefaultValue any    `json:"default_value"`
	IsSecret     bool   `json:"is_secret"`
	IsReadonly   bool   `json:"is_readonly"`
	SortOrder    int    `json:"sort_order"`
	// Configured 与 Hint 只对敏感项有意义：前者表示是否已配置，
	// 后者是末尾若干位的脱敏提示（绝不回显明文）。
	Configured *bool  `json:"configured,omitempty"`
	Hint       string `json:"hint,omitempty"`
}

// handleListSettings 返回全部设置项的元数据与当前值。
//
// 敏感项的 value 一律为空字符串，只回显 configured 与 hint。
func (s *server) handleListSettings(c *gin.Context) {
	if s.deps.Settings == nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "系统设置服务未配置")
		return
	}

	items, err := s.deps.Settings.Items(c.Request.Context(), c.Query("group"))
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "读取设置列表失败")
		return
	}

	views := make([]settingsItemView, 0, len(items))
	for _, it := range items {
		view := settingsItemView{
			Key:          it.Key,
			Name:         it.Name,
			Description:  it.Description,
			Group:        it.Group,
			ValueType:    it.ValueType,
			Value:        it.Value,
			DefaultValue: it.DefaultValue,
			IsSecret:     it.IsSecret,
			IsReadonly:   it.IsReadonly,
			SortOrder:    it.SortOrder,
		}
		if it.IsSecret {
			// 敏感项不回显任何值（连 hint 也可能泄漏末尾字符，只在已配置时给）。
			view.Value = ""
			configured := it.Configured
			view.Configured = &configured
			if configured {
				view.Hint = it.Hint
			}
		}
		views = append(views, view)
	}

	c.JSON(http.StatusOK, gin.H{"items": views})
}

// handleNotImplemented 是尚未实现的二次认证接口的统一占位。
//
// 返回 501 而不是 404：路径是设计文档 §8 约定的最终形态，
// 用它告诉客户端「接口已规划但尚未开放」，与「路径写错」区分开。
func (s *server) handleNotImplemented(feature string) gin.HandlerFunc {
	return func(c *gin.Context) {
		respondError(c, http.StatusNotImplemented, codeNotImplemented, feature+"尚未开放")
	}
}

// 确保 settings 包被引用（类型断言用）。
var _ = settings.ValueTypeString
