package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/diting/diting/internal/search"
)

// 工具名。
//
// MCP 侧只保留一个工具：按软件名/版本/关键词检索漏洞。
// 详情随检索结果一并返回，不再单设「取详情」工具。
const ToolSearchVulnerabilities = "search_vulnerabilities"

// searchInputSchema 是 search_vulnerabilities 的入参 schema（JSON Schema 2020-12）。
//
// 三个参数对应「软件名、版本、其他」：
//   - software_name：软件名，决定检索范围（范围外不做近似兜底）；
//   - version：版本，决定版本命中档位；
//   - keyword：其他（一段相关文字），既做排序信号也做语义/重排语境。
var searchInputSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"properties": map[string]any{
		"software_name": map[string]any{
			"type":        "string",
			"description": "软件名称（必填优先）。用于确定检索范围：软件未收录时返回空结果。",
		},
		"version": map[string]any{
			"type":        "string",
			"description": "软件版本号。给出后只返回与该版本相关的漏洞，版本命中档位见 version_match。",
		},
		"keyword": map[string]any{
			"type":        "string",
			"description": "其他相关文字：漏洞现象、软件描述、漏洞描述等。用于结果排序与语义匹配。",
		},
	},
}

// sourceRefsSchema 是"来源明细"字段的 schema：来源名 + 源内编号。
//
// 调用方据此钻取到各来源的详情页（AVD、NVD、OSV 等）。
var sourceRefsSchema = map[string]any{
	"type": "array",
	"items": map[string]any{
		"type": "object",
		"properties": map[string]any{
			"source":    map[string]any{"type": "string"},
			"source_id": map[string]any{"type": "string"},
		},
		"required": []string{"source", "source_id"},
	},
}

// pocSchema 是 PoC 信号的 schema。
var pocSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"available":  map[string]any{"type": "boolean"},
		"confidence": map[string]any{"type": "string", "enum": []string{"source", "heuristic", "none"}},
		"evidence":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"urls":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"summary":    map[string]any{"type": "string"},
	},
	"required": []string{"available", "confidence", "evidence", "urls", "summary"},
}

// searchOutputSchema 是 search_vulnerabilities 的出参 schema。
var searchOutputSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"items": map[string]any{
			"type": "array",
			"items": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"primary_id":    map[string]any{"type": "string"},
					"title":         map[string]any{"type": "string"},
					"severity":      map[string]any{"type": "string"},
					"cvss_v3_score": map[string]any{"type": "number"},
					"published_at":  map[string]any{"type": "string"},
					"status":        map[string]any{"type": "string"},
					"version_match": map[string]any{"type": "string", "enum": []string{"exact", "range", "unknown"}},
					"scope":         map[string]any{"type": "string", "enum": []string{"in_scope", "out_of_scope_supplement"}},
					"matched_by":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"source_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"sources":       sourceRefsSchema,
					"ref_urls":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"description":   map[string]any{"type": "string"},
					"poc":           pocSchema,
				},
				"required": []string{"primary_id", "title", "severity", "status", "version_match", "scope", "matched_by", "source_ids", "poc"},
			},
		},
		"total":              map[string]any{"type": "integer"},
		"returned":           map[string]any{"type": "integer"},
		"reason":             map[string]any{"type": "string"},
		"message":            map[string]any{"type": "string"},
		"pool_truncated":     map[string]any{"type": "boolean"},
		"scope_supplemented": map[string]any{"type": "boolean"},
		"product_match":      map[string]any{"type": "string"},
		"enhancement_status": map[string]any{"type": "string"},
		"degraded":           map[string]any{"type": "boolean"},
		"degraded_reason":    map[string]any{"type": "string"},
	},
	"required": []string{"items", "total", "returned", "reason", "message"},
}

// ToolDefinition 是工具的对外描述。
//
// 协议层（tools/list）用 map 形态返回，这里给出结构化形态：
// 管理界面要按工具逐个渲染参数表单，需要稳定的字段名而不是靠约定 key 去猜。
type ToolDefinition struct {
	// Name 是工具名（tools/call 用它选中工具）。
	Name string `json:"name"`
	// Title 是工具的中文标题。
	Title string `json:"title"`
	// Description 是工具说明。
	Description string `json:"description"`
	// InputSchema 是入参 schema（JSON Schema 2020-12）。
	InputSchema map[string]any `json:"inputSchema"`
	// OutputSchema 是出参 schema。
	OutputSchema map[string]any `json:"outputSchema"`
	// ReadOnly 表示工具只读（对应协议的 annotations.readOnlyHint）。
	ReadOnly bool `json:"readOnly"`
}

// ToolDefinitions 返回工具清单（顺序固定，便于断言）。
//
// 这是工具定义的唯一来源：协议响应（tools/list）与管理界面的工具清单
// 都从这里生成，避免两处各写一份、改一处漏一处。
func ToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:         ToolSearchVulnerabilities,
			Title:        "检索漏洞",
			Description:  "按软件名、版本与其他相关文字检索本地漏洞库：先按软件名确定受影响范围，再按版本判定、关键词与向量语义排序，返回最匹配的若干条（最多 20 条）。没有符合条件的漏洞时返回空结果并说明原因。",
			InputSchema:  searchInputSchema,
			OutputSchema: searchOutputSchema,
			ReadOnly:     true,
		},
	}
}

// toolDefinitions 返回工具清单（协议格式，顺序固定，便于断言）。
func toolDefinitions() []any {
	defs := ToolDefinitions()
	out := make([]any, 0, len(defs))
	for _, d := range defs {
		out = append(out, map[string]any{
			"name":         d.Name,
			"title":        d.Title,
			"description":  d.Description,
			"inputSchema":  d.InputSchema,
			"outputSchema": d.OutputSchema,
			"annotations": map[string]any{
				"readOnlyHint": d.ReadOnly,
			},
		})
	}
	return out
}

// toolCallParams 解析 tools/call 的参数。
func toolCallParams(params json.RawMessage) (string, map[string]any, error) {
	if len(params) == 0 {
		return "", nil, errors.New("tools/call 缺少 params")
	}
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return "", nil, fmt.Errorf("解析 tools/call 参数失败：%w", err)
	}
	if p.Name == "" {
		return "", nil, errors.New("tools/call 缺少工具名")
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}
	return p.Name, p.Arguments, nil
}

// precisionQueryFromArgs 把工具入参转换成高精度检索参数。
//
// 只接受三个参数：软件名、版本、其他（keyword）。
func precisionQueryFromArgs(args map[string]any) (search.PrecisionQuery, error) {
	q := search.PrecisionQuery{}
	var err error
	// 入参是封闭集合（schema 里 additionalProperties=false）：
	// 传了不认识的参数直接报错，避免调用方以为参数生效了。
	for name := range args {
		switch name {
		case "software_name", "version", "keyword":
		default:
			return q, fmt.Errorf("未知参数 %q，可用参数为 software_name、version、keyword", name)
		}
	}
	if q.SoftwareName, err = optString(args, "software_name"); err != nil {
		return q, err
	}
	if q.Version, err = optString(args, "version"); err != nil {
		return q, err
	}
	if q.Keyword, err = optString(args, "keyword"); err != nil {
		return q, err
	}
	return q, nil
}

// searchPayload 是 search_vulnerabilities 返回给客户端的结构化结果。
type searchPayload struct {
	Items             []search.PrecisionItem `json:"items"`
	Total             int64                  `json:"total"`
	Returned          int                    `json:"returned"`
	Reason            string                 `json:"reason"`
	Message           string                 `json:"message"`
	PoolTruncated     bool                   `json:"pool_truncated"`
	ScopeSupplemented bool                   `json:"scope_supplemented"`
	ProductMatch      string                 `json:"product_match"`
	EnhancementStatus string                 `json:"enhancement_status"`
	Degraded          bool                   `json:"degraded"`
	DegradedReason    string                 `json:"degraded_reason"`
}

// newSearchPayload 把检索结果转成对外载荷。
func newSearchPayload(res search.PrecisionResult) searchPayload {
	items := res.Items
	if items == nil {
		items = []search.PrecisionItem{}
	}
	return searchPayload{
		Items:             items,
		Total:             res.Total,
		Returned:          res.Returned,
		Reason:            res.Reason,
		Message:           res.Message,
		PoolTruncated:     res.PoolTruncated,
		ScopeSupplemented: res.ScopeSupplemented,
		ProductMatch:      res.ProductMatch,
		EnhancementStatus: res.EnhancementStatus,
		Degraded:          res.Degraded,
		DegradedReason:    res.DegradedReason,
	}
}

// optString 读取可选字符串参数。
func optString(args map[string]any, key string) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("参数 %s 必须是字符串", key)
	}
	return s, nil
}

// optInt 读取可选整数参数。
func optInt(args map[string]any, key string) (int, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return 0, nil
	}
	switch n := v.(type) {
	case float64:
		return int(n), nil
	case int:
		return n, nil
	default:
		return 0, fmt.Errorf("参数 %s 必须是整数", key)
	}
}

// ToolCallResult 是一次工具调用的结果。
//
// 与协议信封（content / structuredContent）对应，但不带协议外壳：
// 管理界面用它显示「自测」结果。
type ToolCallResult struct {
	// Text 是文本内容（协议里 content[].text 的内容）。
	Text string
	// Structured 是结构化结果（协议里 structuredContent 的内容）。
	Structured any
	// IsError 表示工具级失败（查不到漏洞这类），不是协议错误。
	IsError bool
	// Enhancement 是本次调用的增强状态（可能为 nil）。
	Enhancement *EnhancementState
}

// CallTool 执行一次工具调用。
//
// 与协议路径（tools/call）共用同一套执行逻辑，但不要求 JSON-RPC 信封：
// 管理界面的「工具自测」直接用它，避免为了试调而伪造协议版本与 _meta。
//
// 返回的 *RPCError 非 nil 表示协议级错误（未知工具、参数不合法、服务内部错误）；
// 工具级失败（例如查不到漏洞）不算错误，由 ToolCallResult.IsError 表达。
func CallTool(ctx context.Context, name string, args map[string]any, deps Deps) (ToolCallResult, *RPCError) {
	if args == nil {
		args = map[string]any{}
	}

	res, rpcErr := executeTool(ctx, name, args, deps)
	if rpcErr != nil {
		return ToolCallResult{}, rpcErr
	}

	out := ToolCallResult{
		IsError:     res.IsError,
		Structured:  res.Payload,
		Enhancement: res.Enhancement,
	}
	out.Text = res.Text
	if out.Text == "" {
		if res.Payload != nil {
			raw, err := json.Marshal(res.Payload)
			if err != nil {
				return ToolCallResult{}, &RPCError{
					Code:    CodeInternal,
					Message: fmt.Sprintf("序列化结果失败：%v", err),
				}
			}
			out.Text = string(raw)
		} else {
			out.Text = "（无内容）"
		}
	}
	return out, nil
}
