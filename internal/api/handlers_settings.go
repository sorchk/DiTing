package api

// 系统设置接口（M1.5-10）：读取、更新与连通性测试。
//
// 设计要点：
//   - **元数据驱动**：设置项的键名、展示名、值类型、分组、只读、排序、默认值
//     全部来自 internal/settings 的目录（唯一来源），接口不再维护第二份清单；
//   - 列表由 system_settings 里的实际行渲染（Settings.Items），目录里存在但
//     库里还没有的键也会补上，保证界面拿到的表单是完整的；
//   - 敏感项（is_secret）存库加密，接口只回显「是否已配置」与末尾提示，
//     **绝不回显明文**；
//   - 单用户模式下 auth.* 键承载账号状态，一律只读，只能由专门的流程修改。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/embedding"
	"github.com/diting/diting/internal/settings"
)

// settingsTestTimeout 是连通性测试的整体超时。
const settingsTestTimeout = 10 * time.Second

// settingsItemView 是单个设置项的视图。
//
// 字段与 internal/settings.Item 一一对应，敏感项的 Value 恒为空。
type settingsItemView struct {
	// Key 是存储键。
	Key string `json:"key"`
	// Name 是展示名。
	Name string `json:"name"`
	// Description 是一句话说明。
	Description string `json:"description"`
	// Group 是分组名。
	Group string `json:"group"`
	// ValueType 是值的 JSON 类型：string / number / bool / json。
	ValueType string `json:"value_type"`
	// Value 是当前值；敏感项恒为空字符串。
	Value any `json:"value"`
	// DefaultValue 是默认值。
	DefaultValue any `json:"default_value"`
	// IsSecret 表示该值加密存储。
	IsSecret bool `json:"is_secret"`
	// IsReadonly 表示该值只读。
	IsReadonly bool `json:"is_readonly"`
	// SortOrder 是同组内的展示顺序。
	SortOrder int `json:"sort_order"`
	// Configured 表示该项是否已设置（值不是 JSON null）。
	Configured bool `json:"configured"`
	// Hint 是敏感值的末尾提示，不足以还原明文。
	Hint string `json:"hint"`
}

// settingsResponse 是设置列表响应。
type settingsResponse struct {
	Items []settingsItemView `json:"items"`
}

// updateSettingsRequest 是更新设置的请求体。
//
// values 的取值语义：字符串/数字/布尔直接写入；null 表示清除该项
// （回到目录默认值 / 环境变量口径）。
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

// handleListSettings 列出系统设置。
func (s *server) handleListSettings(c *gin.Context) {
	ctx := c.Request.Context()

	items := make([]settingsItemView, 0, len(settings.Catalog))
	if s.deps.Settings != nil {
		rows, err := s.deps.Settings.Items(ctx, "")
		if err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "读取系统设置失败")
			return
		}
		for _, row := range rows {
			items = append(items, newSettingsItemView(row))
		}
	}

	// 目录里有、库里还没有的键也要出现在列表里：
	// 这些键的值是「未设置」，前端照样要渲染出输入框。
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		seen[item.Key] = true
	}
	for key, meta := range settings.Catalog {
		if seen[key] {
			continue
		}
		item, ok := settings.CatalogItem(key)
		if !ok {
			continue
		}
		item.IsSecret = meta.IsSecret
		items = append(items, newSettingsItemView(item))
	}
	sortSettingsItems(items)

	c.JSON(http.StatusOK, settingsResponse{Items: items})
}

// handleUpdateSettings 更新系统设置。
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
	if s.deps.Settings == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "当前部署未启用系统设置")
		return
	}

	ctx := c.Request.Context()
	changed := make([]string, 0, len(req.Values))
	for key, raw := range req.Values {
		// 只有目录里存在且可写的键才允许修改。
		meta, ok := settings.Catalog[key]
		if !ok {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, fmt.Sprintf("未知的设置项 %q", key))
			return
		}
		if meta.IsReadonly {
			respondError(c, http.StatusBadRequest, codeInvalidRequest,
				fmt.Sprintf("设置项 %q 只读，不能直接修改", key))
			return
		}

		value, clear, err := normalizeSettingValue(meta, raw)
		if err != nil {
			respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
			return
		}

		if clear {
			if err := s.deps.Settings.Delete(ctx, key); err != nil {
				respondError(c, http.StatusInternalServerError, codeInternal, "清除设置失败")
				return
			}
		} else if err := s.deps.Settings.Set(ctx, key, value, meta.IsSecret); err != nil {
			respondError(c, http.StatusInternalServerError, codeInternal, "写入设置失败")
			return
		}
		changed = append(changed, key)
	}
	sort.Strings(changed)

	s.writeAudit(c, audit.Event{
		Username: s.auditUsername(c),
		Action:   audit.ActionSettingsUpdate,
		Detail:   map[string]any{"keys": changed},
		IP:       s.clientIP(c),
	})

	c.JSON(http.StatusOK, gin.H{"updated": changed})
}

// handleTestSettings 测试某个目标的连通性。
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
		Username: s.auditUsername(c),
		Action:   audit.ActionSettingsTest,
		Detail:   map[string]any{"target": target, "ok": resp.OK},
		IP:       s.clientIP(c),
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
	// 超时在目录里是「秒」，这里按秒解析（历史数据可能是 "30s" 这样的时长字符串，
	// 设置服务两种都认）。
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

// newSettingsItemView 由设置项构造视图。
//
// 敏感项的值一律清空：只保留 configured 与 hint。
func newSettingsItemView(item settings.Item) settingsItemView {
	view := settingsItemView{
		Key:          item.Key,
		Name:         item.Name,
		Description:  item.Description,
		Group:        item.Group,
		ValueType:    item.ValueType,
		DefaultValue: item.DefaultValue,
		IsSecret:     item.IsSecret,
		IsReadonly:   item.IsReadonly,
		SortOrder:    item.SortOrder,
		Configured:   item.Configured,
		Hint:         item.Hint,
	}
	if item.IsSecret {
		view.Value = ""
		return view
	}
	if !item.Configured {
		view.Value = nil
		return view
	}
	view.Value = item.Value
	return view
}

// sortSettingsItems 按分组、排序号、键名排序，保证前端渲染顺序稳定。
func sortSettingsItems(items []settingsItemView) {
	sort.Slice(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		if a.SortOrder != b.SortOrder {
			return a.SortOrder < b.SortOrder
		}
		return a.Key < b.Key
	})
}

// normalizeSettingValue 按目录里的值类型校验并归一化一个设置值。
//
// 第二个返回值表示「清除该项」：请求里给了 null 即清除。
func normalizeSettingValue(meta settings.Meta, raw any) (any, bool, error) {
	if raw == nil {
		return nil, true, nil
	}

	switch meta.ValueType {
	case settings.TypeString:
		text, ok := raw.(string)
		if !ok {
			return nil, false, fmt.Errorf("设置项 %q 需要字符串", meta.Name)
		}
		return text, false, nil
	case settings.TypeNumber:
		switch v := raw.(type) {
		case float64:
			return v, false, nil
		case int:
			return v, false, nil
		case int64:
			return v, false, nil
		case json.Number:
			n, err := v.Int64()
			if err != nil {
				return nil, false, fmt.Errorf("设置项 %q 需要数字", meta.Name)
			}
			return n, false, nil
		case string:
			n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				return nil, false, fmt.Errorf("设置项 %q 需要数字", meta.Name)
			}
			return n, false, nil
		default:
			return nil, false, fmt.Errorf("设置项 %q 需要数字", meta.Name)
		}
	case settings.TypeBool:
		switch v := raw.(type) {
		case bool:
			return v, false, nil
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(v))
			if err != nil {
				return nil, false, fmt.Errorf("设置项 %q 需要布尔值", meta.Name)
			}
			return b, false, nil
		default:
			return nil, false, fmt.Errorf("设置项 %q 需要布尔值", meta.Name)
		}
	case settings.TypeJSON:
		// JSON 类型不额外约束：数组、对象与标量都合法。
		return raw, false, nil
	default:
		return nil, false, fmt.Errorf("设置项 %q 的类型未知", meta.Name)
	}
}

// envDefaultFor 返回某设置项的环境变量默认值。
//
// 超时与周期在目录里是「秒」，这里也返回秒数，避免两套口径。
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
		return strconv.Itoa(int(cfg.EmbeddingTimeout.Seconds()))
	case settings.KeyRerankBaseURL:
		return cfg.RerankBaseURL
	case settings.KeyRerankAPIKey:
		return cfg.RerankAPIKey
	case settings.KeyRerankModel:
		return cfg.RerankModel
	case settings.KeyRerankTimeout:
		return strconv.Itoa(int(cfg.RerankTimeout.Seconds()))
	case settings.KeyAIProxy:
		return cfg.AIProxy
	case settings.KeyETLSyncInterval:
		return strconv.Itoa(int(cfg.ETLSyncInterval.Seconds()))
	case settings.KeyETLUserAgent:
		return cfg.ETLUserAgent
	case settings.KeyETLProxy:
		return cfg.ETLProxy
	case settings.KeyETLAVDEnabled:
		return strconv.FormatBool(cfg.ETLAVDEnabled)
	case settings.KeyETLAVDCrawlInterval:
		return strconv.Itoa(int(cfg.ETLAVDCrawlInterval.Seconds()))
	default:
		return ""
	}
}

// effectiveSetting 读取一项生效设置（库中优先，其次目录默认值，最后环境变量）。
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
//
// 目录里超时与周期是「秒」，设置服务同时兼容 "30s" 这样的历史写法。
func (s *server) effectiveDuration(ctx context.Context, key string) (time.Duration, error) {
	envDefault := time.Duration(0)
	if cfg := s.deps.Cfg; cfg != nil {
		switch key {
		case settings.KeyEmbeddingTimeout:
			envDefault = cfg.EmbeddingTimeout
		case settings.KeyRerankTimeout:
			envDefault = cfg.RerankTimeout
		case settings.KeyETLSyncInterval:
			envDefault = cfg.ETLSyncInterval
		case settings.KeyETLAVDCrawlInterval:
			envDefault = cfg.ETLAVDCrawlInterval
		}
	}
	if s.deps.Settings == nil {
		return envDefault, nil
	}
	return s.deps.Settings.EffectiveDuration(ctx, key, envDefault)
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
