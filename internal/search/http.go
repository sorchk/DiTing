package search

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// 查询参数名（REST 与 MCP 共用同一套语义）。
const (
	ParamSoftwareName     = "software_name"
	ParamVersion          = "version"
	ParamKeyword          = "keyword"
	ParamID               = "id"
	ParamSource           = "source"
	ParamSort             = "sort"
	ParamPage             = "page"
	ParamPageSize         = "page_size"
	ParamIncludeWithdrawn = "include_withdrawn"
	ParamEnableSemantic   = "enable_semantic"
	ParamEnableRerank     = "enable_rerank"
)

// ParseQuery 从 URL 查询参数解析出检索条件。
//
// 参数名与 MCP 工具的入参同名，便于 REST 与 MCP 行为一致。
// 未识别的排序值一律回落到默认排序，不报错。
func ParseQuery(values url.Values) (Query, error) {
	q := Query{
		SoftwareName:     strings.TrimSpace(values.Get(ParamSoftwareName)),
		Version:          strings.TrimSpace(values.Get(ParamVersion)),
		Keyword:          strings.TrimSpace(values.Get(ParamKeyword)),
		ID:               strings.TrimSpace(values.Get(ParamID)),
		Source:           strings.TrimSpace(values.Get(ParamSource)),
		Sort:             strings.TrimSpace(values.Get(ParamSort)),
		IncludeWithdrawn: parseBool(values.Get(ParamIncludeWithdrawn)),
		EnableSemantic:   parseBool(values.Get(ParamEnableSemantic)),
		EnableRerank:     parseBool(values.Get(ParamEnableRerank)),
	}
	if raw := strings.TrimSpace(values.Get(ParamPage)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return Query{}, fmt.Errorf("page 不是合法的整数：%q", raw)
		}
		q.Page = n
	}
	if raw := strings.TrimSpace(values.Get(ParamPageSize)); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return Query{}, fmt.Errorf("page_size 不是合法的整数：%q", raw)
		}
		q.PageSize = n
	}
	return q, nil
}

// Validate 校验查询条件。
//
// 空条件是合法的：不填任何检索条件时返回最近更新的漏洞，
// 所以这里只保留给未来做参数合法性校验用。
func (q Query) Validate() error {
	return nil
}

// parseBool 解析查询参数里的布尔值。
//
// 只认 "1"、"true"、"yes"、"on"（不区分大小写）为真；其余一律为假，
// 避免把 "0" 之类的值误判成真。
func parseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
