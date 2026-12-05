package main

import (
	"context"
	"strings"
	"time"

	"github.com/diting/diting/internal/config"
	"github.com/diting/diting/internal/rerank"
	"github.com/diting/diting/internal/settings"
)

// newReranker 按运行时设置构造重排客户端；未配置或构造失败时返回 nil。
//
// 与 newEmbedder 同口径（D16 / §6.8）：地址、令牌、模型、超时、代理都优先取系统设置，
// 缺失时回落到环境变量。返回 nil 表示「未配置」——检索侧把它当成
// rerank_not_configured 降级，而不是让服务起不来：重排是可选增强（PRD 2.1）。
func newReranker(ctx context.Context, cfg *config.Config, svc *settings.Service) *rerank.Client {
	baseURL := effectiveSetting(ctx, svc, settings.KeyRerankBaseURL, cfg.RerankBaseURL)
	model := effectiveSetting(ctx, svc, settings.KeyRerankModel, cfg.RerankModel)
	apiKey := effectiveSetting(ctx, svc, settings.KeyRerankAPIKey, cfg.RerankAPIKey)
	timeoutStr := effectiveSetting(ctx, svc, settings.KeyRerankTimeout, cfg.RerankTimeout.String())
	proxyURL := effectiveSetting(ctx, svc, settings.KeyAIProxy, cfg.AIProxy)

	if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(model) == "" {
		return nil
	}

	timeout, err := time.ParseDuration(strings.TrimSpace(timeoutStr))
	if err != nil || timeout <= 0 {
		timeout = cfg.RerankTimeout
	}

	httpClient, err := settings.NewHTTPClient(strings.TrimSpace(proxyURL), timeout)
	if err != nil {
		return nil
	}

	client, err := rerank.New(rerank.Config{
		BaseURL:    baseURL,
		APIKey:     apiKey,
		Model:      model,
		Timeout:    timeout,
		HTTPClient: httpClient,
	})
	if err != nil {
		return nil
	}
	return client
}
