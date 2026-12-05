package api

// 系统设置接口（M1.5-10）：读取、更新与连通性测试。
//
// 设置项清单来自 internal/settings 的目录（唯一来源），后端只接受目录内的 key；
// 敏感项存库加密，接口只回显「是否已配置」与末尾提示，不回显明文。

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

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/embedding"
	"github.com/diting/diting/internal/settings"
)

// settingsTestTimeout 是连通性测试的整体超时。
const settingsTestTimeout = 10 * time.Second

// 设置项视图。
type settingsItemView struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Group       string `json:"group"`
	Type        string `json:"type"`
	Description string `json:"description"`
	ReadOnly    bool   `json:"read_only"`
	// Value 是非敏感项的生效值（库中设置优先，其次环境变量）。
	Value string `json:"value,omitempty"`
	// Configured 表示敏感项是否已配置。
	Configured bool `json:"configured,omitempty"`
	// Hint 是敏感值的末尾提示（不足以还原令牌）。
	Hint string `json:"hint,omitempty"`
	// Source 说明生效值来自哪里：database 或 env。
	Source string `json:"source,omitempty"`
}

// settingsResponse 是设置列表响应。
type settingsResponse struct {
	Items []settingsItemView `json:"items"`
}

// updateSettingsRequest 是更新设置的请求体。
//
// values 的取值语义：字符串/数字/布尔直接写入；null 表示清除该项（回到环境变量口径）。
type updateSettingsRequest struct {
	Values map[string]any `json:"values"`
}

// settingsTestRequest 是连通性测试请求体。
type settingsTestRequest struct {
	// Target 是被测目标：embedding 或 rerank。
	Target string `json:"target"`
}

// settingsTestResponse 是连通性测试结果。
type settingsTestResponse struct {
	Target string `json:"target"`
	OK     bool   `json:"ok"`
	// Detail 是成功时的一行说明。
	Detail string `json:"detail,omitempty"`
	// Message 是失败时的原因。
	Message string `json:"message,omitempty"`
	// LatencyMS 是这次探测的耗时（毫秒）。
	LatencyMS int64 `json:"latency_ms"`
}

// handleListSettings 列出系统设置（仅 admin）。
func (s *server) handleListSettings(c *gin.Context) {
	ctx := c.Request.Context()
	items := make([]settingsItemView, 0, len(settings.Catalog()))
	for _, item := range settings.Catalog() {
		view, err := s.settingsItemView(ctx, item)
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "读取系统设置失败")
			return
		}
		items = append(items, view)
	}
	c.JSON(http.StatusOK, settingsResponse{Items: items})
}

// handleUpdateSettings 更新系统设置（仅 admin）。
func (s *server) handleUpdateSettings(c *gin.Context) {
	var req updateSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}
	if len(req.Values) == 0 {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "没有要更新的设置项")
		return
	}

	ctx := c.Request.Context()
	changed := make([]string, 0, len(req.Values))
	for key, raw := range req.Values {
		item, ok := settings.CatalogItem(key)
		if !ok {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, fmt.Sprintf("未知的设置项 %q", key))
			return
		}
		if item.ReadOnly {
			respondError(c, http.StatusBadRequest, codeInvalidRequest,
				fmt.Sprintf("设置项 %q 只读，不能直接修改", key))
			return
		}

		value, clear, err := normalizeSettingValue(item, raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
			return
		}

		var actorID *uuid.UUID
		if user := currentUserOf(c); user != nil {
			id := user.ID
			actorID = &id
		}

		if clear {
			if err := s.deps.Settings.Delete(ctx, key); err != nil {
				respondError(c, http.StatusInternalServerError, codeInternal, "清除设置失败")
				return
			}
		} else if err := s.deps.Settings.Set(ctx, key, value, item.Type == settings.TypeSecret, actorID); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "写入设置失败")
			return
		}
		changed = append(changed, key)
	}

	s.writeAudit(c, audit.Event{
		Action: audit.ActionSettingsUpdate,
		Detail: map[string]any{"keys": changed},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"updated": changed})
}

// handleTestSettings 测试某个目标的连通性（仅 admin）。
func (s *server) handleTestSettings(c *gin.Context) {
	var req settingsTestRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "请求体格式不正确")
		return
	}

	target := strings.ToLower(strings.TrimSpace(req.Target))
	ctx, cancel := context.WithTimeout(c.Request.Context(), settingsTestTimeout)
	defer cancel()

	var (
		resp settingsTestResponse
		err  error
	)
	switch target {
	case "embedding":
		resp, err = s.testEmbedding(ctx)
	case "rerank":
		resp, err = s.testRerank(ctx)
	default:
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "target 只能是 embedding 或 rerank")
		return
	}
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}

	s.writeAudit(c, audit.Event{
		Action: audit.ActionSettingsTest,
		Detail: map[string]any{"target": target, "ok": resp.OK},
		IP:     s.clientIP(c),
	})

	c.JSON(http.StatusOK, resp)
}

// testEmbedding 向向量服务发一条测试文本，验证地址、令牌与模型是否可用。
func (s *server) testEmbedding(ctx context.Context) (settingsTestResponse, error) {
	resp := settingsTestResponse{Target: "embedding"}

	baseURL, err := s.effectiveSetting(ctx, settings.KeyEmbeddingBaseURL)
	if err != nil {
		return resp, err
	}
	model, err := s.effectiveSetting(ctx, settings.KeyEmbeddingModel)
	if err != nil {
		return resp, err
	}
	if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(model) == "" {
		return resp, errors.New("未配置向量服务地址或模型，无法测试")
	}

	apiKey, err := s.effectiveSetting(ctx, settings.KeyEmbeddingAPIKey)
	if err != nil {
		return resp, err
	}
	timeout, err := s.effectiveDuration(ctx, settings.KeyEmbeddingTimeout)
	if err != nil {
		return resp, err
	}
	dim, err := s.effectiveInt(ctx, settings.KeyEmbeddingDim)
	if err != nil {
		return resp, err
	}
	proxy, err := s.effectiveSetting(ctx, settings.KeyAIProxy)
	if err != nil {
		return resp, err
	}

	httpClient, err := settings.NewHTTPClient(strings.TrimSpace(proxy), timeout)
	if err != nil {
		return resp, fmt.Errorf("构造测试客户端失败：%w", err)
	}

	client, err := embedding.New(embedding.Config{
		BaseURL:    baseURL,
		APIKey:     strings.TrimSpace(apiKey),
		Model:      model,
		Dim:        dim,
		Timeout:    timeout,
		HTTPClient: httpClient,
	})
	if err != nil {
		return resp, fmt.Errorf("向量客户端配置不完整：%w", err)
	}

	start := time.Now()
	vectors, err := client.Embed(ctx, []string{"连通性测试"})
	resp.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		resp.Message = err.Error()
		return resp, nil
	}

	resp.OK = true
	resp.Detail = fmt.Sprintf("模型 %s 返回 %d 维向量", model, len(vectors[0]))
	return resp, nil
}

// testRerank 向重排服务发一次最小请求，验证地址与令牌是否可用。
func (s *server) testRerank(ctx context.Context) (settingsTestResponse, error) {
	resp := settingsTestResponse{Target: "rerank"}

	baseURL, err := s.effectiveSetting(ctx, settings.KeyRerankBaseURL)
	if err != nil {
		return resp, err
	}
	model, err := s.effectiveSetting(ctx, settings.KeyRerankModel)
	if err != nil {
		return resp, err
	}
	if strings.TrimSpace(baseURL) == "" || strings.TrimSpace(model) == "" {
		return resp, errors.New("未配置重排服务地址或模型，无法测试")
	}

	apiKey, err := s.effectiveSetting(ctx, settings.KeyRerankAPIKey)
	if err != nil {
		return resp, err
	}
	timeout, err := s.effectiveDuration(ctx, settings.KeyRerankTimeout)
	if err != nil {
		return resp, err
	}
	proxy, err := s.effectiveSetting(ctx, settings.KeyAIProxy)
	if err != nil {
		return resp, err
	}

	httpClient, err := settings.NewHTTPClient(strings.TrimSpace(proxy), timeout)
	if err != nil {
		return resp, fmt.Errorf("构造测试客户端失败：%w", err)
	}

	body, err := json.Marshal(map[string]any{
		"model":     model,
		"query":     "连通性测试",
		"documents": []string{"谛听", "漏洞"},
	})
	if err != nil {
		return resp, fmt.Errorf("构造请求失败：%w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rerankEndpoint(baseURL), bytes.NewReader(body))
	if err != nil {
		return resp, fmt.Errorf("构造请求失败：%w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(apiKey); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}

	start := time.Now()
	res, err := httpClient.Do(req)
	resp.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		resp.Message = fmt.Sprintf("请求失败：%v", err)
		return resp, nil
	}
	defer func() { _ = res.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(res.Body, 4096))
	if err != nil {
		resp.Message = fmt.Sprintf("读取响应失败：%v", err)
		return resp, nil
	}
	if res.StatusCode != http.StatusOK {
		resp.Message = fmt.Sprintf("重排服务返回状态 %d：%s", res.StatusCode, strings.TrimSpace(string(raw)))
		return resp, nil
	}

	resp.OK = true
	resp.Detail = fmt.Sprintf("模型 %s 可用", model)
	return resp, nil
}

// rerankEndpoint 拼出重排接口地址，兼容根地址与已带 /v1 的地址。
func rerankEndpoint(baseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(base, "/v1") {
		return base + "/rerank"
	}
	return base + "/v1/rerank"
}

// settingsItemView 构造单个设置项的视图。
func (s *server) settingsItemView(ctx context.Context, item settings.Item) (settingsItemView, error) {
	view := settingsItemView{
		Key:         item.Key,
		Label:       item.Label,
		Group:       item.Group,
		Type:        item.Type,
		Description: item.Description,
		ReadOnly:    item.ReadOnly,
	}

	envDefault := s.envDefaultFor(item.Key)

	if item.Type == settings.TypeSecret {
		configured := strings.TrimSpace(envDefault) != ""
		hint := ""
		if s.deps.Settings != nil {
			value, ok, err := s.deps.Settings.Get(ctx, item.Key)
			if err != nil {
				return view, err
			}
			if ok && value != nil {
				configured = true
				hint = secretTail(value)
			}
		}
		view.Configured = configured
		view.Hint = hint
		return view, nil
	}

	if s.deps.Settings != nil {
		value, ok, err := s.deps.Settings.Get(ctx, item.Key)
		if err != nil {
			return view, err
		}
		if ok && value != nil {
			view.Value = settingToString(value)
			view.Source = "database"
			return view, nil
		}
	}
	view.Value = envDefault
	view.Source = "env"
	return view, nil
}

// normalizeSettingValue 校验并归一化一个设置值。
//
// 第二个返回值表示「清除该项」：请求里给了 null 即清除。
func normalizeSettingValue(item settings.Item, raw any) (any, bool, error) {
	if raw == nil {
		return nil, true, nil
	}

	switch item.Type {
	case settings.TypeString:
		text, ok := raw.(string)
		if !ok {
			return nil, false, fmt.Errorf("设置项 %q 需要字符串", item.Key)
		}
		return text, false, nil
	case settings.TypeSecret:
		text, ok := raw.(string)
		if !ok {
			return nil, false, fmt.Errorf("设置项 %q 需要字符串", item.Key)
		}
		return strings.TrimSpace(text), false, nil
	case settings.TypeInt:
		switch v := raw.(type) {
		case float64:
			return int64(v), false, nil
		case string:
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil {
				return nil, false, fmt.Errorf("设置项 %q 需要整数", item.Key)
			}
			return n, false, nil
		default:
			return nil, false, fmt.Errorf("设置项 %q 需要整数", item.Key)
		}
	case settings.TypeDuration:
		text, ok := raw.(string)
		if !ok {
			return nil, false, fmt.Errorf("设置项 %q 需要时长字符串（例如 24h）", item.Key)
		}
		if _, err := time.ParseDuration(strings.TrimSpace(text)); err != nil {
			return nil, false, fmt.Errorf("设置项 %q 的时长不合法：%q", item.Key, text)
		}
		return strings.TrimSpace(text), false, nil
	case settings.TypeBool:
		switch v := raw.(type) {
		case bool:
			return v, false, nil
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return nil, false, fmt.Errorf("设置项 %q 需要布尔值", item.Key)
			}
			return b, false, nil
		default:
			return nil, false, fmt.Errorf("设置项 %q 需要布尔值", item.Key)
		}
	default:
		return nil, false, fmt.Errorf("设置项 %q 的类型未知", item.Key)
	}
}

// settingToString 把设置值转成字符串展示。
func settingToString(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case bool:
		return strconv.FormatBool(v)
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case int64:
		return strconv.FormatInt(v, 10)
	case int:
		return strconv.Itoa(v)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// secretTail 取敏感值的末尾 4 位作为提示。
func secretTail(value any) string {
	text := settingToString(value)
	runes := []rune(text)
	if len(runes) <= 4 {
		return text
	}
	return string(runes[len(runes)-4:])
}

// envDefaultFor 返回某设置项的环境变量默认值。
func (s *server) envDefaultFor(key string) string {
	cfg := s.deps.Cfg
	if cfg == nil {
		return ""
	}
	switch key {
	case settings.KeyEmbeddingBaseURL:
		return cfg.EmbeddingBaseURL
	case settings.KeyEmbeddingAPIKey:
		return cfg.EmbeddingAPIKey
	case settings.KeyEmbeddingModel:
		return cfg.EmbeddingModel
	case settings.KeyEmbeddingDim:
		return strconv.Itoa(cfg.EmbeddingDim)
	case settings.KeyEmbeddingTimeout:
		return cfg.EmbeddingTimeout.String()
	case settings.KeyRerankBaseURL:
		return cfg.RerankBaseURL
	case settings.KeyRerankAPIKey:
		return cfg.RerankAPIKey
	case settings.KeyRerankModel:
		return cfg.RerankModel
	case settings.KeyRerankTimeout:
		return cfg.RerankTimeout.String()
	case settings.KeyAIProxy:
		return cfg.AIProxy
	case settings.KeyETLSyncInterval:
		return cfg.ETLSyncInterval.String()
	case settings.KeyETLUserAgent:
		return cfg.ETLUserAgent
	case settings.KeyETLProxy:
		return cfg.ETLProxy
	case settings.KeyETLAVDEnabled:
		return strconv.FormatBool(cfg.ETLAVDEnabled)
	case settings.KeyETLAVDCrawlInterval:
		return cfg.ETLAVDCrawlInterval.String()
	default:
		return ""
	}
}

// effectiveSetting 读取一项生效设置（库中优先，其次环境变量）。
func (s *server) effectiveSetting(ctx context.Context, key string) (string, error) {
	if s.deps.Settings == nil {
		return s.envDefaultFor(key), nil
	}
	value, err := s.deps.Settings.Effective(ctx, key, s.envDefaultFor(key))
	if err != nil {
		return "", err
	}
	return value, nil
}

// effectiveDuration 读取一项时长设置。
func (s *server) effectiveDuration(ctx context.Context, key string) (time.Duration, error) {
	raw, err := s.effectiveSetting(ctx, key)
	if err != nil {
		return 0, err
	}
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("设置项 %q 的时长不合法：%q", key, raw)
	}
	return d, nil
}

// effectiveInt 读取一项整数设置。
func (s *server) effectiveInt(ctx context.Context, key string) (int, error) {
	raw, err := s.effectiveSetting(ctx, key)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("设置项 %q 不是整数：%q", key, raw)
	}
	return n, nil
}
