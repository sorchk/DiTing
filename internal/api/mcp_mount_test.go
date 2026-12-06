package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/auth"
)

// stubMCPHandler 是替身 MCP 处理器，只回显收到的方法。
type stubMCPHandler struct {
	seenMethod string
}

func (h *stubMCPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.seenMethod = r.Method
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"resultType":"complete"}`))
}

// TestMCPEndpointMounted MCP 端点挂在 /mcp，且不受 REST 的 CSRF 守卫约束。
func TestMCPEndpointMounted(t *testing.T) {
	pool := newTestPool(t)
	cfg := newTestCfg()

	gin.SetMode(gin.TestMode)
	stub := &stubMCPHandler{}
	router := NewRouter(Deps{
		Pool:       pool,
		Cfg:        cfg,
		Sessions:   auth.NewSessionManager(pool, cfg.SessionTTL),
		Audit:      audit.New(pool),
		Settings:   newTestSettings(t, pool),
		MCPHandler: stub,
	})

	// 不带 X-DiTing-Request 头、不带 Origin，也不带会话：
	// MCP 面向 AI Agent 客户端，靠 Bearer Token 认证，
	// 不应被 REST 的 CSRF 守卫或会话守卫拦下。
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("MCP 端点被拦下：HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
	if stub.seenMethod != http.MethodPost {
		t.Errorf("MCP 处理器收到的方法 = %q，期望 POST", stub.seenMethod)
	}
}

// TestMCPEndpointNotMounted 未装配 MCP 处理器时，/mcp 返回 404。
func TestMCPEndpointNotMounted(t *testing.T) {
	pool := newTestPool(t)
	cfg := newTestCfg()

	gin.SetMode(gin.TestMode)
	router := NewRouter(Deps{
		Pool:     pool,
		Cfg:      cfg,
		Sessions: auth.NewSessionManager(pool, cfg.SessionTTL),
		Audit:    audit.New(pool),
		Settings: newTestSettings(t, pool),
	})

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("期望 404，实际 HTTP %d，响应体 %s", rr.Code, rr.Body.String())
	}
}
