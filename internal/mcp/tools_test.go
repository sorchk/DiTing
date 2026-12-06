package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/diting/diting/internal/search"
)

// newSearchDeps 构造带检索服务的依赖（用测试库）。
func newSearchDeps(t *testing.T) Deps {
	t.Helper()
	pool := newTokenPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx,
		`INSERT INTO vulnerabilities (primary_id, title, description, severity, cvss_v3_score, published_at, status)
		 VALUES ('CVE-2024-0001','nginx 漏洞','描述','high',7.5,'2024-01-01T00:00:00Z','active')`); err != nil {
		t.Fatalf("写入漏洞失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO vulnerability_sources (vulnerability_id, source, source_id, raw)
		 SELECT id, 'nvd', 'CVE-2024-0001', '{}'::jsonb FROM vulnerabilities WHERE primary_id='CVE-2024-0001'`); err != nil {
		t.Fatalf("写入来源失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO affected_products (vulnerability_id, source, vendor, product, range_kind, version_start, version_end, version_end_inclusive, version_range_raw)
		 SELECT id, 'nvd', 'f5', 'nginx', 'semver', '1.0', '1.9', TRUE, 'seed'
		 FROM vulnerabilities WHERE primary_id='CVE-2024-0001'`); err != nil {
		t.Fatalf("写入受影响产品失败：%v", err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
		 VALUES ('nginx','f5','nginx','nginx','seed')`); err != nil {
		t.Fatalf("写入别名失败：%v", err)
	}

	deps := testDeps()
	deps.Search = search.New(pool)
	return deps
}

func TestHandleJSONRPC_ToolsCall_Search(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolSearchVulnerabilities, map[string]any{"software_name": "nginx", "version": "1.5"}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	if result["resultType"] != "complete" {
		t.Errorf("resultType = %v，期望 complete", result["resultType"])
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("content 异常：%v", result["content"])
	}
	first := content[0].(map[string]any)
	if first["type"] != "text" {
		t.Errorf("content 类型 = %v，期望 text", first["type"])
	}
	text, _ := first["text"].(string)
	var payload search.Result
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("content 文本不是合法 JSON：%v（%s）", err, text)
	}
	if payload.Total != 1 {
		t.Errorf("命中数 = %d，期望 1", payload.Total)
	}

	structured, ok := result["structuredContent"].(search.Result)
	if !ok {
		t.Fatalf("structuredContent 类型异常：%T", result["structuredContent"])
	}
	if structured.Total != 1 || len(structured.Items) != 1 {
		t.Errorf("structuredContent = %+v，期望 1 条", structured)
	}
	if structured.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("主键 = %q，期望 CVE-2024-0001", structured.Items[0].PrimaryID)
	}

	meta := result["_meta"].(map[string]any)
	if meta[MetaEnhancementStatus] != "none" {
		t.Errorf("增强状态 = %v，期望 none", meta[MetaEnhancementStatus])
	}
	if meta[MetaDegraded] != false {
		t.Errorf("降级标记 = %v，期望 false", meta[MetaDegraded])
	}
	if _, ok := meta[MetaDegradedReason]; !ok {
		t.Errorf("_meta 缺少 %s", MetaDegradedReason)
	}
	if meta[MetaTransport] != TransportName {
		t.Errorf("传输标记 = %v，期望 %s", meta[MetaTransport], TransportName)
	}
}

func TestHandleJSONRPC_ToolsCall_GetVulnerability(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolGetVulnerability, map[string]any{"id": "CVE-2024-0001"}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	item, ok := result["structuredContent"].(search.Item)
	if !ok {
		t.Fatalf("structuredContent 类型异常：%T", result["structuredContent"])
	}
	if item.PrimaryID != "CVE-2024-0001" {
		t.Errorf("主键 = %q，期望 CVE-2024-0001", item.PrimaryID)
	}
}

func TestHandleJSONRPC_ToolsCall_NotFound(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolGetVulnerability, map[string]any{"id": "CVE-1999-0000"}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("业务错误应走 isError 结果，实际收到协议错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	if result["isError"] != true {
		t.Errorf("isError = %v，期望 true", result["isError"])
	}
}

func TestHandleJSONRPC_ToolsCall_UnknownTool(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams("not_a_tool", map[string]any{}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
		t.Fatalf("期望参数错误，实际 %+v", resp.Error)
	}
}

func TestHandleJSONRPC_ToolsCall_InvalidArgumentType(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolSearchVulnerabilities, map[string]any{"software_name": 123}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
		t.Fatalf("期望参数错误，实际 %+v", resp.Error)
	}
}

// TestSearchQueryFromArgs_IDAndSource 断言 MCP 工具入参里的 id / source
// 会被解析进检索参数（按漏洞 ID 精准查询、按数据来源检索）。
func TestSearchQueryFromArgs_IDAndSource(t *testing.T) {
	q, err := searchQueryFromArgs(map[string]any{
		"id":     "CVE-2024-0001",
		"source": "osv",
	})
	if err != nil {
		t.Fatalf("解析工具入参失败：%v", err)
	}
	if q.ID != "CVE-2024-0001" {
		t.Errorf("id = %q，期望 CVE-2024-0001", q.ID)
	}
	if q.Source != "osv" {
		t.Errorf("source = %q，期望 osv", q.Source)
	}
}

// TestSearchQueryFromArgs_EnableFlags 断言 MCP 工具入参里的
// enable_semantic / enable_rerank 会被真正解析进检索参数（此前只做校验、不生效）。
func TestSearchQueryFromArgs_EnableFlags(t *testing.T) {
	q, err := searchQueryFromArgs(map[string]any{
		"software_name":   "nginx",
		"enable_semantic": true,
		"enable_rerank":   true,
	})
	if err != nil {
		t.Fatalf("解析工具入参失败：%v", err)
	}
	if !q.EnableSemantic {
		t.Error("enable_semantic 应解析为 true")
	}
	if !q.EnableRerank {
		t.Error("enable_rerank 应解析为 true")
	}

	q, err = searchQueryFromArgs(map[string]any{"software_name": "nginx"})
	if err != nil {
		t.Fatalf("解析工具入参失败：%v", err)
	}
	if q.EnableSemantic || q.EnableRerank {
		t.Errorf("未传开关时应为 false，实际 semantic=%v rerank=%v", q.EnableSemantic, q.EnableRerank)
	}
}
