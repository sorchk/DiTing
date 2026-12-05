package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHandlerAPIPathReturnsJSON404 未命中的接口路径必须返回 JSON 错误体，
// 而不是前端页面——浏览器拿到 HTML 会以为接口挂了。
func TestHandlerAPIPathReturnsJSON404(t *testing.T) {
	h := Handler()
	for _, path := range []string{"/api/v1/not-exist", "/api", "/mcp"} {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, path, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("%s 应返回 404，实际 HTTP %d（响应体 %s）", path, rr.Code, rr.Body.String())
		}
		if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
			t.Fatalf("%s 应返回 JSON，实际 Content-Type %q", path, ct)
		}
		if !strings.Contains(rr.Body.String(), `"code":"not_found"`) {
			t.Fatalf("%s 的错误体不符合约定：%s", path, rr.Body.String())
		}
	}
}

// TestHandlerServesFrontendOrPlaceholder 前端产物存在时命中页面，
// 不存在时返回提示页；两种情况下根路径都不能 5xx。
func TestHandlerServesFrontendOrPlaceholder(t *testing.T) {
	h := Handler()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("根路径应返回 200，实际 HTTP %d（响应体 %s）", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if Built() {
		if !strings.Contains(body, "<html") && !strings.Contains(body, "<!DOCTYPE html") {
			t.Fatalf("根路径返回的不是 HTML 页面：%.200s", body)
		}
		// 前端用 trailingSlash 导出，业务路由是目录形式，目录里的 index.html 要能命中。
		rr2 := httptest.NewRecorder()
		h.ServeHTTP(rr2, httptest.NewRequest(http.MethodGet, "/search/", nil))
		if rr2.Code != http.StatusOK {
			t.Fatalf("/search/ 应返回 200，实际 HTTP %d", rr2.Code)
		}
		if !strings.Contains(rr2.Body.String(), "<html") {
			t.Fatalf("/search/ 返回的不是 HTML 页面：%.200s", rr2.Body.String())
		}
		return
	}
	if !strings.Contains(body, "make web-build") {
		t.Fatalf("未构建前端时应给出构建提示，实际返回：%.200s", body)
	}
}

// TestHandlerSecurityHeaders 静态响应必须带基本安全头。
func TestHandlerSecurityHeaders(t *testing.T) {
	rr := httptest.NewRecorder()
	Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if got := rr.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options 应为 nosniff，实际 %q", got)
	}
	if got := rr.Header().Get("Cache-Control"); got == "" {
		t.Fatal("应设置 Cache-Control")
	}
}
