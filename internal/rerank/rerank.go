// Package rerank 是重排（Cross-Encoder）服务客户端。
//
// 设计依据：docs/superpowers/specs/2026-12-04-diting-design.md §11「Rerank（可选）」与 D14：
//   - 接口按 OpenAI 兼容风格实现：POST {base}/v1/rerank，
//     请求体 {"model","query","documents"}，响应 {"results":[{"index","relevance_score"}]}；
//   - 地址、令牌、模型、超时都可在系统设置页配置（D16），未配置时本包返回 ErrNotConfigured，
//     检索侧据此降级为 rerank_not_configured，而不是让服务起不来；
//   - 重排是**可选增强**：调用方不显式开启就不调用，调用失败也只降级、不报错。
//
// 为什么不放在 internal/search 里：重排客户端可以被独立测试，
// 检索包只依赖一个最小接口（search.Reranker），不与 HTTP 细节耦合。
package rerank

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// 客户端的分类错误：调用方用 errors.Is 区分降级原因。
var (
	// ErrNotConfigured 表示没有配置重排服务（地址或模型缺失）。
	ErrNotConfigured = errors.New("rerank: 重排服务未配置")
	// ErrTimeout 表示请求超时（含 context 截止）。
	ErrTimeout = errors.New("rerank: 重排服务超时")
)

// Config 是客户端配置。
type Config struct {
	// BaseURL 是服务地址。可带 /v1 前缀，也可不带。
	BaseURL string
	// APIKey 是访问令牌（可空：不带 Authorization 头）。
	APIKey string
	// Model 是重排模型名。
	Model string
	// Timeout 是单次请求超时；<=0 时用 3 秒。
	Timeout time.Duration
	// HTTPClient 是发起请求用的客户端（可空：内部构造一个）。
	// 代理与超时统一走 settings.NewHTTPClient，模型 API 与 ETL 各用各的代理（§6.8）。
	HTTPClient *http.Client
}

// defaultTimeout 是默认请求超时（设计文档 G3 / §576：Rerank 内部超时 3s）。
const defaultTimeout = 3 * time.Second

// Client 是重排服务客户端。
type Client struct {
	baseURL    string
	apiKey     string
	model      string
	httpClient *http.Client
}

// New 构造客户端。地址或模型缺失时返回 ErrNotConfigured。
func New(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	model := strings.TrimSpace(cfg.Model)
	if base == "" || model == "" {
		return nil, ErrNotConfigured
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultTimeout
		}
		httpClient = &http.Client{Timeout: timeout}
	}

	return &Client{
		baseURL:    base,
		apiKey:     strings.TrimSpace(cfg.APIKey),
		model:      model,
		httpClient: httpClient,
	}, nil
}

// Model 返回重排模型名。
func (c *Client) Model() string {
	if c == nil {
		return ""
	}
	return c.model
}

// Rerank 对候选文档重排，返回与 documents 等长、顺序一致的分数数组。
//
// 分数越高越相关。返回的数组下标与入参 documents 一一对应，
// 调用方不需要理解服务端返回的 index 字段。
func (c *Client) Rerank(ctx context.Context, query string, documents []string) ([]float64, error) {
	if c == nil {
		return nil, ErrNotConfigured
	}
	if len(documents) == 0 {
		return nil, nil
	}

	body, err := json.Marshal(map[string]any{
		"model":     c.model,
		"query":     query,
		"documents": documents,
	})
	if err != nil {
		return nil, fmt.Errorf("rerank: 构造请求失败: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint(), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("rerank: 构造请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	res, err := c.httpClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeout(err) {
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("rerank: 请求失败: %w", err)
	}
	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("rerank: 读取响应失败: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("rerank: 服务返回状态 %d: %s", res.StatusCode, strings.TrimSpace(truncate(string(raw), 300)))
	}

	var payload struct {
		Results []struct {
			Index          int     `json:"index"`
			RelevanceScore float64 `json:"relevance_score"`
			Score          float64 `json:"score"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("rerank: 解析响应失败: %w", err)
	}

	scores := make([]float64, len(documents))
	for _, item := range payload.Results {
		if item.Index < 0 || item.Index >= len(scores) {
			continue
		}
		score := item.RelevanceScore
		if score == 0 {
			score = item.Score
		}
		scores[item.Index] = score
	}
	return scores, nil
}

// endpoint 拼出重排接口地址，兼容根地址与已带 /v1 的地址。
func (c *Client) endpoint() string {
	if strings.HasSuffix(c.baseURL, "/v1") {
		return c.baseURL + "/rerank"
	}
	return c.baseURL + "/v1/rerank"
}

// isTimeout 判断错误是否是超时（兼容 net.Error 与包装错误）。
func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	var t interface{ Timeout() bool }
	if errors.As(err, &t) {
		return t.Timeout()
	}
	return false
}

// truncate 限制错误信息长度。
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
