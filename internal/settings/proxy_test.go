package settings

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNewHTTPClient_ProxySchemes(t *testing.T) {
	cases := []struct {
		name    string
		proxy   string
		wantErr bool
	}{
		{"空代理直连", "", false},
		{"http 代理", "http://127.0.0.1:1080", false},
		{"https 代理", "https://127.0.0.1:1080", false},
		{"socks5 代理", "socks5://127.0.0.1:1080", false},
		{"socks5h 代理", "socks5h://127.0.0.1:1080", false},
		{"不支持的协议", "ftp://127.0.0.1:1080", true},
		{"无法解析", "://bad-url", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewHTTPClient(tc.proxy, 5*time.Second)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("代理 %q 期望报错，实际返回客户端 %v", tc.proxy, client)
				}
				return
			}
			if err != nil {
				t.Fatalf("代理 %q 期望成功，实际报错：%v", tc.proxy, err)
			}
			if client == nil || client.Transport == nil {
				t.Fatal("客户端或 Transport 为空")
			}
		})
	}
}

func TestNewHTTPClient_UsesProxy(t *testing.T) {
	var hits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("通过代理"))
	}))
	defer proxy.Close()

	client, err := NewHTTPClient(proxy.URL, 5*time.Second)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	resp, err := client.Get("http://example.invalid/probe")
	if err != nil {
		t.Fatalf("请求失败：%v", err)
	}
	defer resp.Body.Close()
	if hits != 1 {
		t.Errorf("代理收到请求数 = %d，期望 1", hits)
	}
}

func TestNewHTTPClient_DirectWhenNoProxy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	client, err := NewHTTPClient("", 5*time.Second)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	resp, err := client.Get(server.URL)
	if err != nil {
		t.Fatalf("请求失败：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot {
		t.Errorf("状态码 = %d，期望 %d", resp.StatusCode, http.StatusTeapot)
	}
}

func TestNewHTTPClient_DefaultTimeout(t *testing.T) {
	client, err := NewHTTPClient("", 0)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	if client.Timeout <= 0 {
		t.Errorf("超时 = %v，期望使用默认正值", client.Timeout)
	}
}
