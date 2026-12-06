package mcp

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/diting/diting/internal/search"
)

// callParams 构造 tools/call 的 params（含 name 与 arguments）。
func callParams(name string, args map[string]any) json.RawMessage {
	if args == nil {
		args = map[string]any{}
	}
	raw, _ := json.Marshal(map[string]any{
		"_meta": map[string]any{
			MetaProtocolVersion:    ProtocolVersion,
			MetaClientCapabilities: map[string]any{},
		},
		"name":      name,
		"arguments": args,
	})
	return raw
}

// testDeps 构造不带数据库的依赖（仅协议层测试用）。
func testDeps() Deps {
	return Deps{
		Tokens:        fakeVerifier{},
		ServerName:    "diting",
		ServerVersion: "0.3.1",
	}
}

// metaParams 构造带规范 _meta 的 params。
func metaParams(extra map[string]any) json.RawMessage {
	meta := map[string]any{
		MetaProtocolVersion:    ProtocolVersion,
		MetaClientCapabilities: map[string]any{},
	}
	for k, v := range extra {
		meta[k] = v
	}
	raw, _ := json.Marshal(map[string]any{"_meta": meta})
	return raw
}

func TestHandleJSONRPC_Discover(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodDiscover,
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	result, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("result 类型异常：%T", resp.Result)
	}
	if result["resultType"] != "complete" {
		t.Errorf("resultType = %v，期望 complete", result["resultType"])
	}
	versions, ok := result["supportedVersions"].([]string)
	if !ok || len(versions) != 1 || versions[0] != ProtocolVersion {
		t.Errorf("supportedVersions = %v，期望 [%s]", result["supportedVersions"], ProtocolVersion)
	}
	caps, ok := result["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities 类型异常：%T", result["capabilities"])
	}
	if _, ok := caps["tools"]; !ok {
		t.Error("capabilities 缺少 tools")
	}
	meta, ok := result["_meta"].(map[string]any)
	if !ok {
		t.Fatalf("_meta 类型异常：%T", result["_meta"])
	}
	info, ok := meta[MetaServerInfo].(map[string]any)
	if !ok {
		t.Fatalf("_meta.%s 类型异常：%T", MetaServerInfo, meta[MetaServerInfo])
	}
	if info["name"] != "diting" {
		t.Errorf("serverInfo.name = %v，期望 diting", info["name"])
	}
}

func TestHandleJSONRPC_ToolsList(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error != nil {
		t.Fatalf("期望成功，收到错误：%+v", resp.Error)
	}
	result := resp.Result.(map[string]any)
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) != 2 {
		t.Fatalf("工具数量 = %v，期望 2", result["tools"])
	}
	names := map[string]bool{}
	for _, item := range tools {
		tool := item.(map[string]any)
		name, _ := tool["name"].(string)
		names[name] = true
		schema, ok := tool["inputSchema"].(map[string]any)
		if !ok || schema == nil {
			t.Errorf("工具 %s 的 inputSchema 不是对象", name)
		}
		if schema["type"] != "object" {
			t.Errorf("工具 %s 的 inputSchema.type = %v，期望 object", name, schema["type"])
		}
		if _, ok := tool["outputSchema"].(map[string]any); !ok {
			t.Errorf("工具 %s 缺少 outputSchema", name)
		}
	}
	for _, want := range []string{ToolSearchVulnerabilities, ToolGetVulnerability} {
		if !names[want] {
			t.Errorf("工具清单缺少 %s", want)
		}
	}
}

// TestHandleJSONRPC_ToolsList_CacheFields 断言 tools/list 结果带 SEP-2549 要求的
// ttlMs 与 cacheScope。
//
// 缺这两个字段时，协商到 2026-07-28 的严格客户端会把整个结果判为非法，
// 表现为「一个工具都没注册」。
func TestHandleJSONRPC_ToolsList_CacheFields(t *testing.T) {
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
	ttl, ok := result["ttlMs"].(int)
	if !ok {
		t.Fatalf("ttlMs 类型异常：%T（期望整数）", result["ttlMs"])
	}
	if ttl < 0 {
		t.Errorf("ttlMs = %d，必须是非负整数", ttl)
	}
	scope, ok := result["cacheScope"].(string)
	if !ok {
		t.Fatalf("cacheScope 类型异常：%T（期望字符串）", result["cacheScope"])
	}
	if scope != "public" && scope != "private" {
		t.Errorf("cacheScope = %q，期望 public 或 private", scope)
	}
}

// TestHandleJSONRPC_Discover_CacheFieldsAndInstructions 断言 server/discover 结果
// 带 ttlMs、cacheScope 与 instructions。
func TestHandleJSONRPC_Discover_CacheFieldsAndInstructions(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodDiscover,
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	result := resp.Result.(map[string]any)
	if _, ok := result["ttlMs"].(int); !ok {
		t.Errorf("ttlMs 类型异常：%T（期望整数）", result["ttlMs"])
	}
	scope, ok := result["cacheScope"].(string)
	if !ok || (scope != "public" && scope != "private") {
		t.Errorf("cacheScope = %v，期望 public 或 private", result["cacheScope"])
	}
	instructions, ok := result["instructions"].(string)
	if !ok || instructions == "" {
		t.Errorf("instructions = %v，期望非空字符串", result["instructions"])
	}
}

func TestHandleJSONRPC_ToolsCall_InvalidParams(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params:  metaParams(map[string]any{"name": "search_vulnerabilities"}),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil {
		t.Fatal("缺少必填参数时期望错误")
	}
	if resp.Error.Code != CodeInvalidParams {
		t.Errorf("错误码 = %d，期望 %d", resp.Error.Code, CodeInvalidParams)
	}
}

func TestHandleJSONRPC_InitializeReturnsUnsupportedVersion(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "initialize",
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil {
		t.Fatal("initialize 期望返回不支持的错误")
	}
	if resp.Error.Code != CodeMethodNotFound {
		t.Errorf("错误码 = %d，期望 %d", resp.Error.Code, CodeMethodNotFound)
	}
	if !contains(resp.Error.Message, ProtocolVersion) {
		t.Errorf("错误消息 %q 必须写明支持的协议版本 %s", resp.Error.Message, ProtocolVersion)
	}
}

func TestHandleJSONRPC_UnknownMethod(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  "foo/bar",
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeMethodNotFound {
		t.Fatalf("期望方法未找到错误，实际 %+v", resp.Error)
	}
}

func TestHandleJSONRPC_RequiresMeta(t *testing.T) {
	// 缺少 _meta 里的协议版本。
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
		Params:  json.RawMessage(`{}`),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeInvalidParams {
		t.Fatalf("期望参数错误，实际 %+v", resp.Error)
	}
	if !contains(resp.Error.Message, MetaProtocolVersion) {
		t.Errorf("错误消息应说明缺少 %s，实际 %q", MetaProtocolVersion, resp.Error.Message)
	}
}

func TestHandleJSONRPC_UnsupportedProtocolVersion(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
		Params:  metaParams(map[string]any{MetaProtocolVersion: "1999-01-01"}),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeUnsupportedProtocol {
		t.Fatalf("期望协议版本错误，实际 %+v", resp.Error)
	}
	data, ok := resp.Error.Data.(map[string]any)
	if !ok {
		t.Fatalf("错误数据异常：%T", resp.Error.Data)
	}
	supported, ok := data["supported"].([]string)
	if !ok || len(supported) != 1 || supported[0] != ProtocolVersion {
		t.Errorf("supported = %v，期望 [%s]", data["supported"], ProtocolVersion)
	}
}

func TestHandleJSONRPC_InvalidJSONRPCVersion(t *testing.T) {
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "1.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsList,
		Params:  metaParams(nil),
	}, testDeps())
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	if resp.Error == nil || resp.Error.Code != CodeInvalidRequest {
		t.Fatalf("期望无效请求错误，实际 %+v", resp.Error)
	}
}

// TestHandleJSONRPC_ToolsCall_Search 需要检索服务；此处只验证参数校验路径。
func TestHandleJSONRPC_ToolsCall_SearchRequiresQuery(t *testing.T) {
	deps := testDeps()
	deps.Search = nil
	resp, err := HandleJSONRPC(context.Background(), Request{
		JSONRPC: "2.0",
		ID:      json.RawMessage(`1`),
		Method:  MethodToolsCall,
		Params: metaParams(map[string]any{
			"name":      ToolSearchVulnerabilities,
			"arguments": map[string]any{},
		}),
	}, deps)
	if err != nil {
		t.Fatalf("处理请求失败：%v", err)
	}
	// 缺少 software_name 与 keyword：检索层会返回空查询错误，这里只确认不是协议级崩溃。
	if resp.Error != nil && resp.Error.Code != CodeInternal && resp.Error.Code != CodeInvalidParams {
		t.Errorf("错误码 = %d，期望参数或内部错误", resp.Error.Code)
	}
}

// contains 判断字符串是否包含子串。
func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// 确认 search 包被引用，避免测试文件里出现未使用导入。
var _ = search.Query{}
