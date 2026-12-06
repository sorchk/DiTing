package settings

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNewBulkHTTPClient_UsesProxy 大体积客户端同样要走代理。
func TestNewBulkHTTPClient_UsesProxy(t *testing.T) {
	var hits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "通过代理")
	}))
	defer proxy.Close()

	client, err := NewBulkHTTPClient(proxy.URL, 5*time.Second)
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

// TestNewBulkHTTPClient_RejectsBadProxy 不支持的代理协议必须报错。
func TestNewBulkHTTPClient_RejectsBadProxy(t *testing.T) {
	if _, err := NewBulkHTTPClient("ftp://127.0.0.1:1080", time.Second); err == nil {
		t.Fatal("期望不支持的代理协议报错，实际返回 nil")
	}
}

// TestNewBulkHTTPClient_IdleTimeoutTriggers 上游发了一半就不动了：
// 空闲超时必须把这次请求掐断，而不是一直挂着。
func TestNewBulkHTTPClient_IdleTimeoutTriggers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "开头")
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		// 之后既不写数据也不结束响应：客户端会一直等下去。
		time.Sleep(2 * time.Second)
	}))
	defer srv.Close()

	client, err := NewBulkHTTPClient("", 300*time.Millisecond)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	start := time.Now()
	resp, err := client.Get(srv.URL)
	if err == nil {
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		err = readErr
		if err == nil {
			t.Fatalf("期望空闲超时，实际读完：%s", string(body))
		}
	}
	if !strings.Contains(err.Error(), "空闲超时") {
		t.Fatalf("错误 = %v，期望包含「空闲超时」", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Errorf("耗时 = %v，期望在空闲超时附近就返回", elapsed)
	}
}

// TestNewBulkHTTPClient_SlowButProgressingIsAllowed 慢速但**持续有数据**的下载
// 不能被空闲超时打断 —— 这正是把整体超时换成空闲超时的目的。
func TestNewBulkHTTPClient_SlowButProgressingIsAllowed(t *testing.T) {
	const chunks = 10
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		for i := 0; i < chunks; i++ {
			_, _ = io.WriteString(w, "x")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			time.Sleep(100 * time.Millisecond)
		}
	}))
	defer srv.Close()

	// 空闲超时（400ms）大于单次间隔（100ms），但小于整个下载耗时（1s）。
	client, err := NewBulkHTTPClient("", 400*time.Millisecond)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("请求失败：%v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("读取失败（慢速下载不该被空闲超时打断）：%v", err)
	}
	if len(body) != chunks {
		t.Errorf("读到的字节数 = %d，期望 %d", len(body), chunks)
	}
}

// TestNewBulkHTTPClient_DefaultIdleTimeout idleTimeout<=0 时用缺省值。
func TestNewBulkHTTPClient_DefaultIdleTimeout(t *testing.T) {
	client, err := NewBulkHTTPClient("", 0)
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	tr, ok := client.Transport.(*idleTimeoutTransport)
	if !ok {
		t.Fatalf("Transport 类型 = %T，期望 *idleTimeoutTransport", client.Transport)
	}
	if tr.idle != defaultIdleTimeout {
		t.Errorf("空闲超时 = %v，期望 %v", tr.idle, defaultIdleTimeout)
	}
	if client.Timeout != bulkOverallTimeout {
		t.Errorf("整体超时 = %v，期望 %v", client.Timeout, bulkOverallTimeout)
	}
}
