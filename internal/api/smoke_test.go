// 本文件是 M1 后端的端到端冒烟测试：把 ETL 入库、REST 检索、MCP 工具调用
// 三条路径串在一条可重复执行的链路上。
//
// 覆盖的计划要求（Task 16 Step 1）：
//  1. 建库、迁移；
//  2. 用 etl.Pipeline 灌入一条 fake 源记录（nginx 1.0-1.9 受影响）；
//  3. 启动 router + mcp handler；
//  4. admin setup + 登录拿 cookie；
//  5. REST 搜索 "nginx" → 命中；
//  6. 创建 MCP token（直接插库），用 Bearer 调 tools/call search_vulnerabilities
//     → 同样命中，且 _meta 含 com.diting/degraded。
//
// 数据隔离：全部测试在 diting_test_* 隔离 schema 内进行，不触碰远程库 public schema。
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/mcp"
	"github.com/diting/diting/internal/search"
	"github.com/diting/diting/internal/settings"
	"github.com/diting/diting/internal/version"
)

// 冒烟测试用的固定数据。
const (
	// smokeSource 是假数据来源标识（与真实来源同名，便于验证来源相关逻辑）。
	smokeSource = "cvelistv5"
	// smokePrimaryID 是灌入漏洞的规范 ID。
	smokePrimaryID = "CVE-2024-0001"
	// smokeSourceID 是灌入漏洞的源内 ID。
	smokeSourceID = "CVE-2024-0001"
	// smokeVendor / smokeProduct 是受影响产品的归一化厂商与产品名。
	smokeVendor  = "nginx"
	smokeProduct = "nginx"
	// smokeVersion 是检索时使用的版本号（落在 1.0.0-1.9.0 区间内）。
	smokeVersion = "1.5.0"
	// smokeToken 是 MCP Bearer Token 明文（只存在于本测试进程内）。
	smokeToken = "smoke-test-token-value"
)

// fakeSmokeAdapter 是一个只返回单条记录的假适配器。
//
// 它实现 etl.Adapter 接口，由 etl.Pipeline 驱动走完整的入库链路
// （幂等写入、身份归一、受影响产品落库、别名派生、审计与同步状态登记）。
type fakeSmokeAdapter struct {
	record domain.SourceRecord
}

func (a *fakeSmokeAdapter) Name() string { return smokeSource }

func (a *fakeSmokeAdapter) Fetch(context.Context, etl.Cursor) (etl.Batch, error) {
	return etl.Batch{Records: []domain.SourceRecord{a.record}}, nil
}

// smokeRecord 构造冒烟用的源记录。
//
// 字段取值要点：
//   - Vendor / Product 用小写，保证与检索侧归一口径（domain.NormalizeVendor /
//     NormalizeProduct）一致，否则别名表与受影响产品表的连接条件会落空；
//   - 版本区间用 semver 语义，1.0.0 起、1.9.0 止（含端点），查询版本 1.5.0 命中。
func smokeRecord() domain.SourceRecord {
	score := 9.8
	published := time.Date(2024, 1, 15, 10, 0, 0, 0, time.UTC)
	modified := published.Add(24 * time.Hour)
	return domain.SourceRecord{
		Source:   smokeSource,
		SourceID: smokeSourceID,
		Raw:      json.RawMessage(`{"cveId":"CVE-2024-0001","fake":true}`),
		Vulnerability: domain.Vulnerability{
			PrimaryID:      smokePrimaryID,
			Title:          "nginx 缓冲区溢出漏洞",
			Description:    "冒烟测试用的假漏洞记录。",
			Severity:       domain.SeverityCritical,
			CVSSv3Score:    &score,
			CVSSv3Vector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			PublishedAt:    &published,
			ModifiedAt:     &modified,
			Status:         domain.StatusActive,
			RefURLs:        []string{"https://example.invalid/cve/CVE-2024-0001"},
			VulnType:       "CWE-787",
			CWEIDs:         []string{"CWE-787"},
			IsDomesticOnly: false,
		},
		Affected: []domain.AffectedProduct{{
			Source:              smokeSource,
			Vendor:              smokeVendor,
			Product:             smokeProduct,
			ProductDisplay:      smokeProduct,
			RangeKind:           "semver",
			VersionStart:        "1.0.0",
			VersionEnd:          "1.9.0",
			VersionEndInclusive: true,
		}},
	}
}

// newSmokeEnv 装配冒烟测试环境：隔离 schema + 迁移 + REST 路由 + MCP 端点。
//
// REST 与 MCP 挂在同一个 gin 引擎上，与生产装配（cmd/diting/main.go）一致：
// MCP 走独立端点 POST /mcp，用 Bearer Token 认证，不受 CSRF 守卫约束。
func newSmokeEnv(t *testing.T) *smokeEnv {
	t.Helper()

	pool := newTestPool(t)
	cfg := newTestCfg()

	gin.SetMode(gin.TestMode)
	settingsSvc := newTestSettings(t, pool)
	recorder := audit.New(pool)
	mcpHandler := mcp.NewHandler(mcp.Deps{
		Search:         search.New(pool),
		Tokens:         mcp.NewDBTokenVerifier(pool),
		Audit:          mcp.NewAuditSink(recorder),
		ServerName:     "diting",
		ServerVersion:  "0.3.1",
		AllowedOrigins: nil,
	})

	return &smokeEnv{
		pool:     pool,
		cfg:      cfg,
		settings: settingsSvc,
		router: NewRouter(Deps{
			Pool:       pool,
			Cfg:        cfg,
			Sessions:   auth.NewSessionManager(pool, cfg.SessionTTL),
			Audit:      recorder,
			Settings:   settingsSvc,
			MCPHandler: mcpHandler,
		}),
	}
}

// ingestSmokeRecord 通过 etl.Pipeline 灌入冒烟数据。
func ingestSmokeRecord(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	adapter := &fakeSmokeAdapter{record: smokeRecord()}
	pipeline := etl.NewPipeline(pool, []etl.Adapter{adapter})
	res, err := pipeline.Run(t.Context(), smokeSource)
	if err != nil {
		t.Fatalf("灌入冒烟数据失败：%v", err)
	}
	if res.Upserted != 1 || res.Failed != 0 {
		t.Fatalf("灌入冒烟数据结果异常：%+v", res)
	}
}

// createSmokeMCPToken 直接向 mcp_tokens 表写入一个 MCP 令牌。
//
// 库里只存令牌的 SHA-256 摘要（与生产口径一致），明文只在调用方手里。
func createSmokeMCPToken(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	sum := sha256.Sum256([]byte(smokeToken))
	hash := hex.EncodeToString(sum[:])
	const q = `
		INSERT INTO mcp_tokens (name, token_prefix, token_hash)
		VALUES ($1, $2, $3)`
	if _, err := pool.Exec(t.Context(), q, "冒烟令牌", smokeToken[:6], hash); err != nil {
		t.Fatalf("创建 MCP 令牌失败：%v", err)
	}
}

// TestEndToEnd_SearchThroughRESTAndMCP 是 M1 后端的端到端冒烟测试。
func TestEndToEnd_SearchThroughRESTAndMCP(t *testing.T) {
	e := newSmokeEnv(t)

	// 1) 建库、迁移已在 newSmokeEnv 内完成。
	// 2) 灌入假源记录。
	ingestSmokeRecord(t, e.pool)

	// 3) 启动 router + mcp handler 已在 newSmokeEnv 内完成。
	// 4) admin setup + 登录拿 cookie。
	cookie := e.setupAdmin(t)

	// 5) REST 搜索 "nginx" → 命中。
	rr := e.do(t, http.MethodPost, "/api/v1/vulnerabilities/search", map[string]any{
		"software_name": smokeProduct,
		"version":       smokeVersion,
	}, cookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("REST 检索失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var restResp searchResponseShape
	if err := json.Unmarshal(rr.Body.Bytes(), &restResp); err != nil {
		t.Fatalf("解析 REST 检索响应失败：%v", err)
	}
	if restResp.Total != 1 {
		t.Fatalf("REST 检索命中数 = %d，期望 1；响应体 %s", restResp.Total, rr.Body.String())
	}
	if len(restResp.Items) != 1 {
		t.Fatalf("REST 检索返回条数 = %d，期望 1", len(restResp.Items))
	}
	item := restResp.Items[0]
	if item.PrimaryID != smokePrimaryID {
		t.Errorf("REST 检索命中 primary_id = %q，期望 %q", item.PrimaryID, smokePrimaryID)
	}
	if item.VersionMatch != string(version.KindRange) {
		t.Errorf("REST 检索 version_match = %q，期望 %q", item.VersionMatch, version.KindRange)
	}
	if item.SourceIDs == nil {
		t.Error("REST 检索结果的 source_ids 不能为 null")
	}

	// 6) 创建 MCP 令牌，用 Bearer 调 tools/call → 同样命中，且 _meta 含降级信号。
	createSmokeMCPToken(t, e.pool)

	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      mcp.ToolSearchVulnerabilities,
			"arguments": map[string]any{"software_name": smokeProduct, "version": smokeVersion},
			"_meta": map[string]any{
				mcp.MetaProtocolVersion:    mcp.ProtocolVersion,
				mcp.MetaClientCapabilities: map[string]any{},
			},
		},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 MCP 请求失败：%v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+smokeToken)
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.ProtocolVersion)
	req.Header.Set(mcp.HeaderMcpMethod, "tools/call")
	req.Header.Set(mcp.HeaderMcpName, mcp.ToolSearchVulnerabilities)
	mcpRR := httptest.NewRecorder()
	e.router.ServeHTTP(mcpRR, req)

	if mcpRR.Code != http.StatusOK {
		t.Fatalf("MCP 工具调用失败：HTTP %d，响应体 %s", mcpRR.Code, mcpRR.Body.String())
	}
	var mcpResp struct {
		Result struct {
			ResultType        string          `json:"resultType"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			Meta              map[string]any  `json:"_meta"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(mcpRR.Body.Bytes(), &mcpResp); err != nil {
		t.Fatalf("解析 MCP 响应失败：%v", err)
	}
	if mcpResp.Error != nil {
		t.Fatalf("MCP 返回错误：%d %s", mcpResp.Error.Code, mcpResp.Error.Message)
	}
	if mcpResp.Result.ResultType != "complete" {
		t.Errorf("MCP resultType = %q，期望 complete", mcpResp.Result.ResultType)
	}
	if _, ok := mcpResp.Result.Meta[mcp.MetaDegraded]; !ok {
		t.Errorf("MCP 响应 _meta 缺少 %s 键：%v", mcp.MetaDegraded, mcpResp.Result.Meta)
	}
	if _, ok := mcpResp.Result.Meta[mcp.MetaEnhancementStatus]; !ok {
		t.Errorf("MCP 响应 _meta 缺少 %s 键：%v", mcp.MetaEnhancementStatus, mcpResp.Result.Meta)
	}

	var mcpSearch struct {
		Items []struct {
			PrimaryID    string `json:"primary_id"`
			VersionMatch string `json:"version_match"`
		} `json:"items"`
		Total int64 `json:"total"`
	}
	if err := json.Unmarshal(mcpResp.Result.StructuredContent, &mcpSearch); err != nil {
		t.Fatalf("解析 MCP 结构化结果失败：%v", err)
	}
	if mcpSearch.Total != 1 || len(mcpSearch.Items) != 1 {
		t.Fatalf("MCP 检索命中数 = %d（条数 %d），期望 1；结果 %s",
			mcpSearch.Total, len(mcpSearch.Items), string(mcpResp.Result.StructuredContent))
	}
	if mcpSearch.Items[0].PrimaryID != smokePrimaryID {
		t.Errorf("MCP 检索命中 primary_id = %q，期望 %q", mcpSearch.Items[0].PrimaryID, smokePrimaryID)
	}
}

// searchResponseShape 是 REST 检索响应的最小结构（只断言用到的字段）。
type searchResponseShape struct {
	Items []struct {
		PrimaryID    string   `json:"primary_id"`
		VersionMatch string   `json:"version_match"`
		SourceIDs    []string `json:"source_ids"`
	} `json:"items"`
	Total int64 `json:"total"`
}

// TestEndToEnd_MCPToolCallRejectsBadToken 确认 MCP 端点对无效令牌统一返回 401。
func TestEndToEnd_MCPToolCallRejectsBadToken(t *testing.T) {
	e := newSmokeEnv(t)

	raw, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
		"params": map[string]any{
			"_meta": map[string]any{
				mcp.MetaProtocolVersion:    mcp.ProtocolVersion,
				mcp.MetaClientCapabilities: map[string]any{},
			},
		},
	})
	if err != nil {
		t.Fatalf("序列化 MCP 请求失败：%v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer not-a-real-token")
	req.Header.Set(mcp.HeaderProtocolVersion, mcp.ProtocolVersion)
	req.Header.Set(mcp.HeaderMcpMethod, "tools/list")
	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("无效令牌应返回 401，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if got := rr.Header().Get("WWW-Authenticate"); got == "" {
		t.Error("401 响应缺少 WWW-Authenticate 头")
	}
}

// TestEndToEnd_MCPLegacyHandshake 验证 2025-11-25 兼容层的端到端链路。
//
// 官方 SDK（MCP Inspector、Claude Desktop 等）仍停留在 2025-11-25：先 initialize
// 拿会话 ID，再带 Mcp-Session-Id 发 tools/list、tools/call，全程不带任何 Mcp-* 头。
// 这条用例保证这条路在真实路由下可用（mcp 包的用例只覆盖 handler，不覆盖挂载）。
func TestEndToEnd_MCPLegacyHandshake(t *testing.T) {
	e := newSmokeEnv(t)
	ingestSmokeRecord(t, e.pool)
	_ = e.setupAdmin(t)
	createSmokeMCPToken(t, e.pool)

	// 1) initialize：不带 Mcp-Method / MCP-Protocol-Version 头。
	initBody := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  mcp.MethodInitialize,
		"params": map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "smoke", "version": "1.0.0"},
		},
	}
	rr := e.doRawMCP(t, initBody, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("initialize 失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	sessionID := rr.Header().Get(mcp.HeaderSessionID)
	if sessionID == "" {
		t.Fatalf("initialize 响应缺少 %s 头", mcp.HeaderSessionID)
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string         `json:"protocolVersion"`
			Capabilities    map[string]any `json:"capabilities"`
			ServerInfo      map[string]any `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &initResp); err != nil {
		t.Fatalf("解析 initialize 响应失败：%v", err)
	}
	if initResp.Result.ProtocolVersion != "2025-11-25" {
		t.Errorf("协商版本 = %q，期望 2025-11-25", initResp.Result.ProtocolVersion)
	}
	if _, ok := initResp.Result.Capabilities["tools"]; !ok {
		t.Errorf("capabilities 缺少 tools：%v", initResp.Result.Capabilities)
	}
	if initResp.Result.ServerInfo["name"] != "diting" {
		t.Errorf("serverInfo.name = %v，期望 diting", initResp.Result.ServerInfo["name"])
	}

	sessionHeader := map[string]string{mcp.HeaderSessionID: sessionID}

	// 2) initialized 通知 → 202。
	rr = e.doRawMCP(t, map[string]any{"jsonrpc": "2.0", "method": mcp.MethodNotificationsInitialized}, sessionHeader)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("initialized 通知期望 202，实际 %d", rr.Code)
	}

	// 3) tools/list。
	rr = e.doRawMCP(t, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, sessionHeader)
	if rr.Code != http.StatusOK {
		t.Fatalf("tools/list 失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析 tools/list 响应失败：%v", err)
	}
	if len(listResp.Result.Tools) != 2 {
		t.Fatalf("工具数 = %d，期望 2", len(listResp.Result.Tools))
	}

	// 4) tools/call：命中同一条漏洞。
	rr = e.doRawMCP(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      mcp.ToolSearchVulnerabilities,
			"arguments": map[string]any{"software_name": smokeProduct, "version": smokeVersion},
		},
	}, sessionHeader)
	if rr.Code != http.StatusOK {
		t.Fatalf("tools/call 失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	var callResp struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StructuredContent json.RawMessage `json:"structuredContent"`
			IsError           bool            `json:"isError"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &callResp); err != nil {
		t.Fatalf("解析 tools/call 响应失败：%v", err)
	}
	if callResp.Error != nil {
		t.Fatalf("tools/call 返回错误：%d %s", callResp.Error.Code, callResp.Error.Message)
	}
	if callResp.Result.IsError {
		t.Errorf("isError 应为 false")
	}
	if len(callResp.Result.Content) == 0 || callResp.Result.Content[0].Type != "text" {
		t.Fatalf("content 不合法：%+v", callResp.Result.Content)
	}
	var legacySearch searchResponseShape
	if err := json.Unmarshal(callResp.Result.StructuredContent, &legacySearch); err != nil {
		t.Fatalf("解析结构化结果失败：%v", err)
	}
	if legacySearch.Total != 1 || len(legacySearch.Items) != 1 {
		t.Fatalf("旧版 tools/call 命中数 = %d（条数 %d），期望 1",
			legacySearch.Total, len(legacySearch.Items))
	}
	if legacySearch.Items[0].PrimaryID != smokePrimaryID {
		t.Errorf("命中 primary_id = %q，期望 %q", legacySearch.Items[0].PrimaryID, smokePrimaryID)
	}
}

// doRawMCP 直接向 /mcp 发一次原始 JSON-RPC 请求。
//
// 与 TestEndToEnd_SearchThroughRESTAndMCP 里手写请求的区别：这里默认只带
// Authorization，不补任何 Mcp-* 头 —— 正是旧版客户端（≤2025-11-25）的行为。
func (e *smokeEnv) doRawMCP(t *testing.T, body map[string]any, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()

	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("序列化 MCP 请求失败：%v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+smokeToken)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}

// smokeEnv 是冒烟测试的环境。
//
// 单用户模式：账号状态存放在 system_settings 的 auth.* 键上，
// setup + login 之后即可访问受保护的接口。
type smokeEnv struct {
	pool   *pgxpool.Pool
	cfg    *config.Config
	router *gin.Engine
	// settings 是设置服务（单用户模式下账号状态存放在这里）。
	settings *settings.Service
}

// setupAdmin 执行初始化并登录，返回会话 Cookie 值。
func (e *smokeEnv) setupAdmin(t *testing.T) string {
	t.Helper()

	rr := e.do(t, http.MethodPost, "/api/v1/setup", map[string]any{
		"password":        testPassword,
		"display_name":    "DiTing",
		"bootstrap_token": testSetupToken,
	}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("初始化失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}

	// 初始化后账号处于「必须改密」状态，这里先解除限制再登录。
	if err := e.settings.Set(t.Context(), settings.KeyAuthMustChangePassword, false, false); err != nil {
		t.Fatalf("解除必须改密失败：%v", err)
	}

	rr = e.do(t, http.MethodPost, "/api/v1/auth/login", map[string]any{
		"password": testPassword,
	}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("登录失败：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	return cookieFrom(rr)
}

// do 发起一次 REST 请求；cookie 为空字符串表示不带会话。
func (e *smokeEnv) do(t *testing.T, method, path string, body any, cookie string) *httptest.ResponseRecorder {
	t.Helper()

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("序列化请求体失败：%v", err)
		}
		reader = bytes.NewReader(raw)
	}

	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DiTing-Request", "1")
	req.Header.Set("Origin", testOrigin)
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: cookie})
	}

	rr := httptest.NewRecorder()
	e.router.ServeHTTP(rr, req)
	return rr
}
