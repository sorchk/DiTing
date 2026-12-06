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
	var payload searchPayload
	if err := json.Unmarshal([]byte(text), &payload); err != nil {
		t.Fatalf("content 文本不是合法 JSON：%v（%s）", err, text)
	}
	if payload.Total != 1 {
		t.Errorf("命中数 = %d，期望 1", payload.Total)
	}
	if payload.Returned != 1 {
		t.Errorf("返回条数 = %d，期望 1", payload.Returned)
	}
	if payload.Reason != search.PrecisionReasonOK {
		t.Errorf("结论分类 = %q，期望 %s", payload.Reason, search.PrecisionReasonOK)
	}

	structured, ok := result["structuredContent"].(searchPayload)
	if !ok {
		t.Fatalf("structuredContent 类型异常：%T", result["structuredContent"])
	}
	if structured.Total != 1 || len(structured.Items) != 1 {
		t.Errorf("structuredContent = %+v，期望 1 条", structured)
	}
	if structured.Items[0].PrimaryID != "CVE-2024-0001" {
		t.Errorf("主键 = %q，期望 CVE-2024-0001", structured.Items[0].PrimaryID)
	}
	if structured.Items[0].VersionMatch != "range" {
		t.Errorf("版本命中 = %q，期望 range", structured.Items[0].VersionMatch)
	}
	if structured.Items[0].Scope != search.PrecisionScopeInScope {
		t.Errorf("范围标记 = %q，期望 %s", structured.Items[0].Scope, search.PrecisionScopeInScope)
	}

	meta := result["_meta"].(map[string]any)
	if meta[MetaEnhancementStatus] != "none" {
		t.Errorf("增强状态 = %v，期望 none", meta[MetaEnhancementStatus])
	}
	if meta[MetaDegraded] != true {
		t.Errorf("降级标记 = %v，期望 true（测试环境没有向量服务）", meta[MetaDegraded])
	}
	if _, ok := meta[MetaDegradedReason]; !ok {
		t.Errorf("_meta 缺少 %s", MetaDegradedReason)
	}
	if meta[MetaTransport] != TransportName {
		t.Errorf("传输标记 = %v，期望 %s", meta[MetaTransport], TransportName)
	}
	if meta[MetaReason] != search.PrecisionReasonOK {
		t.Errorf("结论分类元数据 = %v，期望 %s", meta[MetaReason], search.PrecisionReasonOK)
	}
	if _, ok := meta[MetaPoolTruncated]; !ok {
		t.Errorf("_meta 缺少 %s", MetaPoolTruncated)
	}
	if _, ok := meta[MetaProductMatch]; !ok {
		t.Errorf("_meta 缺少 %s", MetaProductMatch)
	}
}

// TestHandleJSONRPC_ToolsCall_SearchNoMatch 断言没有符合条件的漏洞时返回空结果，
// 而不是回退成「最近更新的漏洞」。
func TestHandleJSONRPC_ToolsCall_SearchNoMatch(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolSearchVulnerabilities, map[string]any{"software_name": "不存在的软件xyz"}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	structured, ok := result["structuredContent"].(searchPayload)
	if !ok {
		t.Fatalf("structuredContent 类型异常：%T", result["structuredContent"])
	}
	if len(structured.Items) != 0 {
		t.Errorf("条目数 = %d，期望 0", len(structured.Items))
	}
	if structured.Total != 0 {
		t.Errorf("命中数 = %d，期望 0", structured.Total)
	}
	if structured.Reason != search.PrecisionReasonProductUnresolved {
		t.Errorf("结论分类 = %q，期望 %s", structured.Reason, search.PrecisionReasonProductUnresolved)
	}
	if structured.Message == "" {
		t.Error("无命中时应给出说明文案")
	}
}

// TestHandleJSONRPC_ToolsCall_OnlySearchTool 断言工具清单里只有检索工具，
// 取详情的工具已下线（详情随检索结果一起返回）。
func TestHandleJSONRPC_ToolsCall_OnlySearchTool(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	result := resp.Result.(map[string]any)
	tools, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("tools 异常：%v", result["tools"])
	}
	if len(tools) != 1 {
		t.Fatalf("工具数 = %d，期望 1", len(tools))
	}
	tool := tools[0].(map[string]any)
	if tool["name"] != ToolSearchVulnerabilities {
		t.Errorf("工具名 = %v，期望 %s", tool["name"], ToolSearchVulnerabilities)
	}
	schema := tool["inputSchema"].(map[string]any)
	props := schema["properties"].(map[string]any)
	for _, want := range []string{"software_name", "version", "keyword"} {
		if _, ok := props[want]; !ok {
			t.Errorf("入参 schema 缺少 %s", want)
		}
	}
	if len(props) != 3 {
		t.Errorf("入参个数 = %d，期望 3", len(props))
	}
}

func TestHandleJSONRPC_ToolsCall_NotFound(t *testing.T) {
	deps := newSearchDeps(t)
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  callParams(ToolSearchVulnerabilities, map[string]any{"software_name": "不存在的软件xyz"}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("查不到漏洞不是协议错误，实际收到协议错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	if result["isError"] == true {
		t.Error("无命中是正常结果，不应标记 isError")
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

// TestPrecisionQueryFromArgs 断言 MCP 工具入参（软件名、版本、其他）
// 会被解析进高精度检索参数。
func TestPrecisionQueryFromArgs(t *testing.T) {
	q, err := precisionQueryFromArgs(map[string]any{
		"software_name": "nginx",
		"version":       "1.5",
		"keyword":       "远程代码执行",
	})
	if err != nil {
		t.Fatalf("解析工具入参失败：%v", err)
	}
	if q.SoftwareName != "nginx" {
		t.Errorf("software_name = %q，期望 nginx", q.SoftwareName)
	}
	if q.Version != "1.5" {
		t.Errorf("version = %q，期望 1.5", q.Version)
	}
	if q.Keyword != "远程代码执行" {
		t.Errorf("keyword = %q，期望 远程代码执行", q.Keyword)
	}
}

// TestPrecisionQueryFromArgs_InvalidType 断言参数类型不对时直接报错。
func TestPrecisionQueryFromArgs_InvalidType(t *testing.T) {
	if _, err := precisionQueryFromArgs(map[string]any{"version": 123}); err == nil {
		t.Error("版本参数类型不对时应报错")
	}
}
