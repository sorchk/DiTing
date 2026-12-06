// 本文件实现 MCP 服务的运维接口：工具清单与工具自测。
//
// 设计要点：
//   - 工具清单与 MCP 协议里的 tools/list 同源（都来自 internal/mcp.ToolDefinitions），
//     界面上看到的就是外部客户端能调到的；
//   - 自测直接调用 internal/mcp.CallTool，不伪造 JSON-RPC 信封：
//     试调的是工具本身，而不是协议外壳；
//   - 仅管理员可用：自测能读全量漏洞库，属于高权限操作。

package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/mcp"
)

// mcpToolView 是工具清单里的一项。
//
// 入参 schema 用 snake_case 字段名（input_schema / output_schema），
// 与本项目其它 REST 接口的命名口径一致。
type mcpToolView struct {
	Name         string         `json:"name"`
	Title        string         `json:"title"`
	Description  string         `json:"description"`
	InputSchema  map[string]any `json:"input_schema"`
	OutputSchema map[string]any `json:"output_schema,omitempty"`
	// ReadOnly 表示工具只读。
	ReadOnly bool `json:"read_only"`
}

// mcpToolListResponse 是工具清单响应。
type mcpToolListResponse struct {
	Items []mcpToolView `json:"items"`
}

// mcpToolTestRequest 是工具自测请求。
type mcpToolTestRequest struct {
	// Name 是要调用的工具名。
	Name string `json:"name"`
	// Arguments 是工具入参（按工具的 input_schema 填写）。
	Arguments map[string]any `json:"arguments"`
}

// mcpToolTestResponse 是工具自测响应。
type mcpToolTestResponse struct {
	// Name 是被调用的工具名。
	Name string `json:"name"`
	// OK 表示调用过程没有出错（工具级失败时为 false）。
	OK bool `json:"ok"`
	// IsError 表示工具级失败（例如查不到漏洞）。
	IsError bool `json:"is_error"`
	// Text 是工具返回的文本内容。
	Text string `json:"text"`
	// Structured 是工具返回的结构化结果。
	Structured any `json:"structured,omitempty"`
	// DurationMS 是本次调用耗时（毫秒）。
	DurationMS int64 `json:"duration_ms"`
}

// handleListMCPTools 列出本服务对外提供的 MCP 工具（仅 admin）。
func (s *server) handleListMCPTools(c *gin.Context) {
	defs := mcp.ToolDefinitions()
	items := make([]mcpToolView, 0, len(defs))
	for _, d := range defs {
		items = append(items, mcpToolView{
			Name:         d.Name,
			Title:        d.Title,
			Description:  d.Description,
			InputSchema:  d.InputSchema,
			OutputSchema: d.OutputSchema,
			ReadOnly:     d.ReadOnly,
		})
	}
	c.JSON(http.StatusOK, mcpToolListResponse{Items: items})
}

// handleTestMCPTool 试调一次 MCP 工具（仅 admin）。
//
// 错误映射：
//   - 请求体不是合法 JSON / 工具名缺失 → 400 invalid_request；
//   - 未知工具、参数不合法 → 400 invalid_request（把工具名与原因回给界面）；
//   - 其它内部错误 → 500 internal_error（固定文案，不暴露内部细节）。
//
// 工具级失败（例如查不到漏洞）不算接口错误：HTTP 200，由 is_error 表达。
func (s *server) handleTestMCPTool(c *gin.Context) {
	var req mcpToolTestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请选择要测试的工具")
		return
	}

	deps := mcp.Deps{Search: s.searchService()}

	start := time.Now()
	res, rpcErr := mcp.CallTool(c.Request.Context(), name, req.Arguments, deps)
	elapsed := time.Since(start)
	if rpcErr != nil {
		if rpcErr.Code == mcp.CodeInvalidParams {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, rpcErr.Message)
			return
		}
		respondError(c, http.StatusInternalServerError, codeInternal, "工具调用失败")
		return
	}

	// 自测也留痕：谁在什么时候试了哪个工具，审计日志可查。
	s.writeAudit(c, audit.Event{
		Action: audit.ActionMCPToolCall,
		Detail: map[string]any{"tool": name, "source": "admin_console"},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, mcpToolTestResponse{
		Name:       name,
		OK:         !res.IsError,
		IsError:    res.IsError,
		Text:       res.Text,
		Structured: res.Structured,
		DurationMS: elapsed.Milliseconds(),
	})
}
