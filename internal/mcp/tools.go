package mcp

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/diting/diting/internal/search"
)

// 工具名。
const (
	ToolSearchVulnerabilities = "search_vulnerabilities"
	ToolGetVulnerability      = "get_vulnerability"
)

// searchInputSchema 是 search_vulnerabilities 的入参 schema（JSON Schema 2020-12）。
var searchInputSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"properties": map[string]any{
		"software_name":     map[string]any{"type": "string"},
		"version":           map[string]any{"type": "string"},
		"keyword":           map[string]any{"type": "string"},
		"id":                map[string]any{"type": "string"},
		"source":            map[string]any{"type": "string"},
		"sort":              map[string]any{"type": "string", "enum": []string{"cvss", "published_desc", "published_asc", "type"}},
		"page":              map[string]any{"type": "integer", "minimum": 1},
		"page_size":         map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
		"include_withdrawn": map[string]any{"type": "boolean"},
		"enable_semantic":   map[string]any{"type": "boolean"},
		"enable_rerank":     map[string]any{"type": "boolean"},
	},
	// 允许一个条件都不给：不填时返回最近更新的漏洞。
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
					"status":        map[string]any{"type": "string"},
					"version_match": map[string]any{"type": "string"},
					"source_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"sources":       sourceRefsSchema,
					"ref_urls":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
				"required": []string{"primary_id", "title", "severity", "status", "version_match", "source_ids"},
			},
		},
		"total":              map[string]any{"type": "integer"},
		"page":               map[string]any{"type": "integer"},
		"page_size":          map[string]any{"type": "integer"},
		"enhancement_status": map[string]any{"type": "string"},
		"degraded":           map[string]any{"type": "boolean"},
		"degraded_reason":    map[string]any{"type": "string"},
	},
	"required": []string{"items", "total", "page", "page_size", "enhancement_status", "degraded", "degraded_reason"},
}

// getInputSchema 是 get_vulnerability 的入参 schema。
var getInputSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"required":             []string{"id"},
	"properties": map[string]any{
		"id": map[string]any{"type": "string"},
	},
}

// getOutputSchema 是 get_vulnerability 的出参 schema。
var getOutputSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"primary_id":    map[string]any{"type": "string"},
		"title":         map[string]any{"type": "string"},
		"severity":      map[string]any{"type": "string"},
		"status":        map[string]any{"type": "string"},
		"version_match": map[string]any{"type": "string"},
		"source_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"sources":       sourceRefsSchema,
		"ref_urls":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"description":   map[string]any{"type": "string"},
	},
	"required": []string{"primary_id", "title", "severity", "status", "version_match", "source_ids"},
}

// toolDefinitions 返回工具清单（顺序固定，便于断言）。
func toolDefinitions() []any {
	return []any{
		map[string]any{
			"name":         ToolSearchVulnerabilities,
			"title":        "检索漏洞",
			"description":  "按软件名、版本、关键词、漏洞 ID 或数据来源检索本地漏洞库；不填条件时返回最近更新的漏洞。",
			"inputSchema":  searchInputSchema,
			"outputSchema": searchOutputSchema,
			"annotations": map[string]any{
				"readOnlyHint": true,
			},
		},
		map[string]any{
			"name":         ToolGetVulnerability,
			"title":        "获取漏洞详情",
			"description":  "按主键获取单条漏洞详情。",
			"inputSchema":  getInputSchema,
			"outputSchema": getOutputSchema,
			"annotations": map[string]any{
				"readOnlyHint": true,
			},
		},
	}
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

// searchQueryFromArgs 把工具入参转换成检索参数。
func searchQueryFromArgs(args map[string]any) (search.Query, error) {
	q := search.Query{}
	var err error
	if q.SoftwareName, err = optString(args, "software_name"); err != nil {
		return q, err
	}
	if q.Version, err = optString(args, "version"); err != nil {
		return q, err
	}
	if q.Keyword, err = optString(args, "keyword"); err != nil {
		return q, err
	}
	if q.ID, err = optString(args, "id"); err != nil {
		return q, err
	}
	if q.Source, err = optString(args, "source"); err != nil {
		return q, err
	}
	if q.Sort, err = optString(args, "sort"); err != nil {
		return q, err
	}
	if q.Page, err = optInt(args, "page"); err != nil {
		return q, err
	}
	if q.PageSize, err = optInt(args, "page_size"); err != nil {
		return q, err
	}
	if q.IncludeWithdrawn, err = optBool(args, "include_withdrawn"); err != nil {
		return q, err
	}
	if q.EnableSemantic, err = optBool(args, "enable_semantic"); err != nil {
		return q, err
	}
	if q.EnableRerank, err = optBool(args, "enable_rerank"); err != nil {
		return q, err
	}
	return q, nil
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

// optBool 读取可选布尔参数。
func optBool(args map[string]any, key string) (bool, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("参数 %s 必须是布尔值", key)
	}
	return b, nil
}

// stringArg 读取必填字符串参数。
func stringArg(args map[string]any, key string) (string, error) {
	s, err := optString(args, key)
	if err != nil {
		return "", err
	}
	if s == "" {
		return "", fmt.Errorf("缺少必填参数 %s", key)
	}
	return s, nil
}
