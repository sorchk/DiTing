package rerank

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewRequiresBaseURLAndModel(t *testing.T) {
	if _, err := New(Config{BaseURL: "http://x", Model: ""}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("缺模型时应返回 ErrNotConfigured，实际 %v", err)
	}
	if _, err := New(Config{BaseURL: "  ", Model: "bge-reranker"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("缺地址时应返回 ErrNotConfigured，实际 %v", err)
	}
	if _, err := New(Config{BaseURL: "http://x", Model: "m"}); err != nil {
		t.Fatalf("配置完整时应构造成功，实际 %v", err)
	}
}

func TestRerankReturnsScoresInDocumentOrder(t *testing.T) {
	var gotPath string
	var gotBody string
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"index":1,"relevance_score":0.2},{"index":0,"relevance_score":0.9}]}`))
	}))
	defer srv.Close()

	client, err := New(Config{BaseURL: srv.URL, Model: "m", APIKey: "k"})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}

	scores, err := client.Rerank(context.Background(), "谛听", []string{"a", "b"})
	if err != nil {
		t.Fatalf("重排失败：%v", err)
	}
	if len(scores) != 2 {
		t.Fatalf("分数条数应为 2，实际 %d", len(scores))
	}
	if scores[0] != 0.9 || scores[1] != 0.2 {
		t.Fatalf("分数顺序不对，实际 %v", scores)
	}
	if gotPath != "/v1/rerank" {
		t.Fatalf("请求路径应为 /v1/rerank，实际 %s", gotPath)
	}
	if gotAuth != "Bearer k" {
		t.Fatalf("应带 Bearer 令牌，实际 %q", gotAuth)
	}
	if !strings.Contains(gotBody, `"query":"谛听"`) || !strings.Contains(gotBody, `"documents":["a","b"]`) {
		t.Fatalf("请求体内容不对：%s", gotBody)
	}
}

func TestRerankWithV1SuffixEndpoint(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"results":[{"index":0,"relevance_score":1}]}`))
	}))
	defer srv.Close()

	client, err := New(Config{BaseURL: srv.URL + "/v1", Model: "m"})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	if _, err := client.Rerank(context.Background(), "q", []string{"a"}); err != nil {
		t.Fatalf("重排失败：%v", err)
	}
	if gotPath != "/v1/rerank" {
		t.Fatalf("带 /v1 的地址请求路径应为 /v1/rerank，实际 %s", gotPath)
	}
}

func TestRerankHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid api key"}`))
	}))
	defer srv.Close()

	client, err := New(Config{BaseURL: srv.URL, Model: "m"})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	_, err = client.Rerank(context.Background(), "q", []string{"a"})
	if err == nil {
		t.Fatal("应返回错误")
	}
	if !strings.Contains(err.Error(), "401") || !strings.Contains(err.Error(), "invalid api key") {
		t.Fatalf("错误信息应含状态码与服务端文案，实际 %v", err)
	}
}

func TestRerankTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()

	client, err := New(Config{
		BaseURL: srv.URL,
		Model:   "m",
		HTTPClient: &http.Client{
			Timeout: 20 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	_, err = client.Rerank(context.Background(), "q", []string{"a"})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("应返回 ErrTimeout，实际 %v", err)
	}
}

func TestRerankContextDeadline(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()

	client, err := New(Config{BaseURL: srv.URL, Model: "m"})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = client.Rerank(ctx, "q", []string{"a"})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("应返回 ErrTimeout，实际 %v", err)
	}
}

func TestRerankEmptyDocuments(t *testing.T) {
	client, err := New(Config{BaseURL: "http://x", Model: "m"})
	if err != nil {
		t.Fatalf("构造客户端失败：%v", err)
	}
	scores, err := client.Rerank(context.Background(), "q", nil)
	if err != nil {
		t.Fatalf("空文档列表不应报错：%v", err)
	}
	if scores != nil {
		t.Fatalf("空文档列表应返回 nil，实际 %v", scores)
	}
}

func TestRerankNilClient(t *testing.T) {
	var client *Client
	if _, err := client.Rerank(context.Background(), "q", []string{"a"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil 客户端应返回 ErrNotConfigured，实际 %v", err)
	}
	if client.Model() != "" {
		t.Fatalf("nil 客户端模型名应为空")
	}
}
