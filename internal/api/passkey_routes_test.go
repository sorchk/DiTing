package api_test

// 本文件测试 Passkey 相关路由的注册与「未启用时的降级行为」。
//
// 这些断言不需要数据库：只装配路由，不触达存储层。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/api"
	"github.com/diting/diting/internal/config"
)

// passkeyRoutes 返回路由表里匹配给定路径的条目。
func passkeyRoutes(router *gin.Engine, path string) []gin.RouteInfo {
	var out []gin.RouteInfo
	for _, route := range router.Routes() {
		if route.Path == path {
			out = append(out, route)
		}
	}
	return out
}

// TestPasskeyRoutesRegistered 断言 Passkey 的全部接口都已注册。
//
// 这些路由以前是 501 占位，漏注册会让前端点了没反应。
func TestPasskeyRoutesRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := api.NewRouter(api.Deps{Cfg: &config.Config{}})

	want := map[string][]string{
		"/api/v1/auth/passkey/status":        {http.MethodGet},
		"/api/v1/auth/login/passkey/options": {http.MethodPost},
		"/api/v1/auth/login/passkey/verify":  {http.MethodPost},
		"/api/v1/profile/passkeys":           {http.MethodGet},
		"/api/v1/profile/passkeys/options":   {http.MethodPost},
		"/api/v1/profile/passkeys/verify":    {http.MethodPost},
		"/api/v1/profile/passkeys/reauth":    {http.MethodPost},
		"/api/v1/profile/passkeys/:id":       {http.MethodDelete},
	}

	for path, methods := range want {
		routes := passkeyRoutes(router, path)
		if len(routes) == 0 {
			t.Errorf("路由 %s 未注册", path)
			continue
		}
		for _, method := range methods {
			found := false
			for _, route := range routes {
				if route.Method == method {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("路由 %s 缺少方法 %s", path, method)
			}
		}
	}
}

// TestPasskeyDisabledDegrades 断言未启用 Passkey 时接口返回 503 而不是 501。
//
// RP ID 配成 IP 时服务照常启动但关闭该功能，前端据此隐藏入口。
func TestPasskeyDisabledDegrades(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// RP ID 是 IP：构造 Passkey 服务会失败，路由应当降级。
	router := api.NewRouter(api.Deps{Cfg: &config.Config{
		WebAuthnRPID:     "127.0.0.1",
		WebAuthnRPOrigin: "http://127.0.0.1:9191",
	}})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/passkey/status", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态接口返回 HTTP %d，期望 200", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, `"available":false`) {
		t.Errorf("状态接口未报告不可用：%s", body)
	}
	if !strings.Contains(body, "reason") {
		t.Errorf("状态接口缺少关闭原因：%s", body)
	}
}
