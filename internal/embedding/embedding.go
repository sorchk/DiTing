// Package embedding 提供 OpenAI 兼容的向量（Embedding）客户端。
//
// 设计依据：docs/superpowers/specs/2026-12-04-diting-design.md §14 M2-01
// （Embedding 客户端按 OpenAI 兼容接口 POST /v1/embeddings，支持超时与维度校验，
// 地址/令牌/模型/超时/ai.proxy 全部取自系统设置）。
package embedding

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrNotConfigured 表示向量服务地址、模型或维度缺失。
	ErrNotConfigured = errors.New("embedding: 未配置向量服务")
	// ErrDimensionMismatch 表示返回的向量维度与配置不一致。
	ErrDimensionMismatch = errors.New("embedding: 向量维度不匹配")
	// ErrTimeout 表示请求向量服务超时。
	ErrTimeout = errors.New("embedding: 向量服务请求超时")
)

// Config 是向量客户端配置，字段与系统设置一一对应。
type Config struct {
	// BaseURL 为 OpenAI 兼容服务根地址，例如 http://host:8001 或 http://host:8001/v1。
	BaseURL string
	// APIKey 为 Bearer 令牌，可为空。
	APIKey string
	// Model 为向量模型名，例如 bge-m3。
	Model string
	// Dim 为期望的向量维度，例如 1024。
	Dim int
	// Timeout 为单次请求超时。
	Timeout time.Duration
	// HTTPClient 可选，外部注入（例如带代理的客户端）。
	HTTPClient *http.Client
	// MaxInputRunes 为单条文本的最大字符数，超出部分截断。
	// 留空时取 defaultMaxInputRunes。
	MaxInputRunes int
}

// defaultMaxInputRunes 是单条文本的默认字符上限。
//
// 为什么要有上限：向量服务对超长输入直接返回 400（实测 bge-m3 在 2 万字符可用、
// 2.5 万字符必失败），而真实数据里存在描述上万字符的漏洞（PoC 全文、复现步骤）。
// 截断只影响召回排序的粒度——向量本来就是摘要，不影响可用性；
// 不截断则这几条记录会永远失败，占着失败队列。
const defaultMaxInputRunes = 8000

// Client 是向量客户端。
type Client struct {
	baseURL       string
	apiKey        string
	model         string
	dim           int
	timeout       time.Duration
	httpClient    *http.Client
	maxInputRunes int
}

// New 按配置创建客户端。地址、模型、维度缺一即返回 ErrNotConfigured。
func New(cfg Config) (*Client, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" || strings.TrimSpace(cfg.Model) == "" || cfg.Dim <= 0 {
		return nil, ErrNotConfigured
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	maxRunes := cfg.MaxInputRunes
	if maxRunes <= 0 {
		maxRunes = defaultMaxInputRunes
	}
	return &Client{
		baseURL:       base,
		apiKey:        strings.TrimSpace(cfg.APIKey),
		model:         strings.TrimSpace(cfg.Model),
		dim:           cfg.Dim,
		timeout:       timeout,
		httpClient:    cfg.HTTPClient,
		maxInputRunes: maxRunes,
	}, nil
}

// Dim 返回期望的向量维度。
func (c *Client) Dim() int { return c.dim }

// Model 返回向量模型名。
func (c *Client) Model() string { return c.model }

type embedRequest struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

type embedResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Embed 对一批文本求向量，返回顺序与输入一致。
func (c *Client) Embed(ctx context.Context, texts []string) ([][]float32, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	// 超长文本先截断，避免向量服务直接 400（见 defaultMaxInputRunes 的说明）。
	inputs := make([]string, len(texts))
	for i, t := range texts {
		inputs[i] = truncateRunes(t, c.maxInputRunes)
	}

	body, err := json.Marshal(embedRequest{Model: c.model, Input: inputs})
	if err != nil {
		return nil, fmt.Errorf("embedding: 构造请求失败: %w", err)
	}

	url := c.endpoint()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("embedding: 构造请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	client := c.httpClient
	if client == nil {
		client = &http.Client{Timeout: c.timeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeout(err) {
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("embedding: 请求向量服务失败: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) || isTimeout(err) {
			return nil, fmt.Errorf("%w: %v", ErrTimeout, err)
		}
		return nil, fmt.Errorf("embedding: 读取响应失败: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		msg := extractErrorMessage(raw)
		return nil, fmt.Errorf("embedding: 向量服务返回状态 %d: %s", resp.StatusCode, msg)
	}

	var parsed embedResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("embedding: 解析响应失败: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return nil, fmt.Errorf("embedding: 向量服务返回错误: %s", parsed.Error.Message)
	}
	if len(parsed.Data) == 0 {
		return nil, fmt.Errorf("embedding: 向量服务未返回向量")
	}

	vectors := make([][]float32, len(texts))
	for _, item := range parsed.Data {
		idx := item.Index
		if idx < 0 || idx >= len(texts) {
			return nil, fmt.Errorf("embedding: 响应索引越界 %d", idx)
		}
		if len(item.Embedding) != c.dim {
			return nil, fmt.Errorf("%w: 期望 %d 维，实际 %d 维", ErrDimensionMismatch, c.dim, len(item.Embedding))
		}
		vectors[idx] = item.Embedding
	}
	for i, v := range vectors {
		if v == nil {
			return nil, fmt.Errorf("embedding: 响应缺少第 %d 条向量", i)
		}
	}
	return vectors, nil
}

// endpoint 拼出 OpenAI 兼容的嵌入接口地址。
// 兼容两种配置：根地址（追加 /v1/embeddings）与已带 /v1 的地址（追加 /embeddings）。
func (c *Client) endpoint() string {
	if strings.HasSuffix(c.baseURL, "/v1") {
		return c.baseURL + "/embeddings"
	}
	return c.baseURL + "/v1/embeddings"
}

// FormatVector 把向量格式化为 pgvector 可接受的字面量，例如 [1,2.5,-3]。
func FormatVector(v []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(f), 'f', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// truncateRunes 按字符数截断文本（不是字节数——中文一个字三个字节，
// 按字节截会把中文砍成乱码）。
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}

func extractErrorMessage(raw []byte) string {
	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(raw, &parsed); err == nil {
		if parsed.Error.Message != "" {
			return parsed.Error.Message
		}
		if parsed.Message != "" {
			return parsed.Message
		}
	}
	s := strings.TrimSpace(string(raw))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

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
