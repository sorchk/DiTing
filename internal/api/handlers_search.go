// 本文件实现漏洞检索 REST 接口 POST /api/v1/vulnerabilities/search。
//
// 设计要点：
//   - 检索逻辑全部复用 internal/search 服务，本层只做「参数归一 + 结果组装 + 错误映射」；
//   - URL 查询参数与 JSON 请求体都能传条件，URL 查询参数按字段覆盖请求体；
//   - 任何内部错误（SQL 细节、堆栈、连接串）都不外泄，统一返回固定文案。
package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/search"
)

// 检索接口的提示文案。
const (
	// msgSearchBodyFormat 请求体不是合法 JSON 时的提示。
	msgSearchBodyFormat = "请求体格式不正确"
	// msgSearchInternal 检索执行失败时的固定提示（不暴露内部细节）。
	msgSearchInternal = "检索失败"
)

// maxSearchBodyBytes 是请求体大小上限（1 MiB），避免超大请求体占用内存。
const maxSearchBodyBytes = 1 << 20

// searchRequest 是检索接口的请求体，字段与 search.Query 一一对应（JSON 用下划线命名）。
//
// 字段全部用指针：用于区分「字段缺省」与「字段显式给值」，
// 这样 URL 查询参数才能按字段覆盖请求体，而不是整体二选一。
type searchRequest struct {
	SoftwareName     *string `json:"software_name"`
	Version          *string `json:"version"`
	Keyword          *string `json:"keyword"`
	ID               *string `json:"id"`
	Source           *string `json:"source"`
	Sort             *string `json:"sort"`
	Page             *int    `json:"page"`
	PageSize         *int    `json:"page_size"`
	IncludeWithdrawn *bool   `json:"include_withdrawn"`
	EnableSemantic   *bool   `json:"enable_semantic"`
	EnableRerank     *bool   `json:"enable_rerank"`
}

// searchSourceView 是漏洞在某来源下的编号（带来源名）。
//
// 用于前端钻取：同一个 CVE 在 nvd / cvelistv5 / avd 下是三条不同的源内记录，
// 只有带上来源名才能拼出各自的详情页地址。
type searchSourceView struct {
	Source   string `json:"source"`
	SourceID string `json:"source_id"`
}

// searchItemView 是单条检索结果的对外视图。
type searchItemView struct {
	PrimaryID    string             `json:"primary_id"`
	Title        string             `json:"title"`
	Severity     string             `json:"severity"`
	Status       string             `json:"status"`
	VersionMatch string             `json:"version_match"`
	SourceIDs    []string           `json:"source_ids"`
	Sources      []searchSourceView `json:"sources"`
	RefURLs      []string           `json:"ref_urls"`
	Description  string             `json:"description"`
	CVSSV3Score  *float64           `json:"cvss_v3_score"`
	PublishedAt  *string            `json:"published_at"`
	Software     string             `json:"software"`
}

// searchResponse 是检索接口的响应体。
type searchResponse struct {
	Items             []searchItemView `json:"items"`
	Total             int64            `json:"total"`
	Page              int              `json:"page"`
	PageSize          int              `json:"page_size"`
	EnhancementStatus string           `json:"enhancement_status"`
	Degraded          bool             `json:"degraded"`
	DegradedReason    string           `json:"degraded_reason"`
}

// searchService 返回检索服务实例。
//
// 优先用注入的 Search（serve 装配时带向量客户端，M2 语义检索才生效）；
// 测试或未注入时退回按连接池构造的纯工程检索，行为与 M1 一致。
func (s *server) searchService() *search.Service {
	if s.deps.Search != nil {
		return s.deps.Search
	}
	return search.New(s.deps.Pool)
}

// handleSearch 处理漏洞检索请求。
//
// 错误映射：
//   - 请求体不是合法 JSON → 400 invalid_request；
//   - 其它内部错误 → 500 internal_error（固定文案，不含内部细节）。
//
// 检索条件为空不是错误：不填任何条件时返回最近更新的漏洞。
func (s *server) handleSearch(c *gin.Context) {
	body, err := readSearchBody(c)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, msgSearchBodyFormat)
		return
	}

	q, software, err := mergeSearchQuery(c.Request.URL.Query(), body)
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, err.Error())
		return
	}

	res, err := s.searchService().Search(c.Request.Context(), q)
	if err != nil {
		// 内部错误：只回固定文案，不暴露 SQL 错误、堆栈或连接信息。
		respondError(c, http.StatusInternalServerError, codeInternal, msgSearchInternal)
		return
	}

	c.JSON(http.StatusOK, newSearchResponse(res, software))
}

// readSearchBody 读取并解析请求体。
//
// 返回值：
//   - body：解析后的请求体；请求体为空时为 nil；
//   - err：请求体不是合法 JSON（或超出大小上限）时返回错误。
func readSearchBody(c *gin.Context) (*searchRequest, error) {
	if c.Request == nil || c.Request.Body == nil {
		return nil, nil
	}

	raw, err := io.ReadAll(io.LimitReader(c.Request.Body, maxSearchBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("读取请求体失败：%w", err)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		// 没有请求体：条件可能全部来自 URL 查询参数。
		return nil, nil
	}

	var req searchRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return nil, fmt.Errorf("请求体格式不正确：%w", err)
	}
	return &req, nil
}

// mergeSearchQuery 合并 URL 查询参数与请求体，产出最终的检索条件。
//
// 优先级规则：URL 查询参数按字段覆盖请求体同名参数。
// URL 里显式给空串的参数视为「没给」，回落到请求体，避免 ?software_name=
// 这类写法把请求体里有效的条件顶掉。
//
// 实现方式：先把请求体的字段写成同名查询参数，再让 URL 查询参数覆盖，
// 最后统一交给 search.ParseQuery 解析一次——这样请求体与 URL 的语义
// （分页归一、布尔解析、排序回落）完全一致，本文件不另写一套解析逻辑。
//
// 返回值：
//   - q：最终的检索条件；
//   - software：请求里的 software_name 原样文本（用于响应回显，可能为空串）；
//   - err：参数不合法（非法分页等）。
func mergeSearchQuery(values url.Values, body *searchRequest) (search.Query, string, error) {
	// 先铺请求体的值。
	merged := make(url.Values, len(values)+9)
	if body != nil {
		if body.SoftwareName != nil {
			merged.Set(search.ParamSoftwareName, *body.SoftwareName)
		}
		if body.Version != nil {
			merged.Set(search.ParamVersion, *body.Version)
		}
		if body.Keyword != nil {
			merged.Set(search.ParamKeyword, *body.Keyword)
		}
		if body.ID != nil {
			merged.Set(search.ParamID, *body.ID)
		}
		if body.Source != nil {
			merged.Set(search.ParamSource, *body.Source)
		}
		if body.Sort != nil {
			merged.Set(search.ParamSort, *body.Sort)
		}
		if body.Page != nil {
			merged.Set(search.ParamPage, strconv.Itoa(*body.Page))
		}
		if body.PageSize != nil {
			merged.Set(search.ParamPageSize, strconv.Itoa(*body.PageSize))
		}
		if body.IncludeWithdrawn != nil {
			merged.Set(search.ParamIncludeWithdrawn, strconv.FormatBool(*body.IncludeWithdrawn))
		}
		if body.EnableSemantic != nil {
			merged.Set(search.ParamEnableSemantic, strconv.FormatBool(*body.EnableSemantic))
		}
		if body.EnableRerank != nil {
			merged.Set(search.ParamEnableRerank, strconv.FormatBool(*body.EnableRerank))
		}
	}

	// 再让 URL 查询参数覆盖同名参数（URL 优先）。
	for k, v := range values {
		if len(v) == 0 || strings.TrimSpace(v[0]) == "" {
			// 空值视为没给，保留请求体里的值。
			continue
		}
		merged[k] = v
	}

	q, err := search.ParseQuery(merged)
	if err != nil {
		// 分页参数不是合法整数等：按参数错误拒绝。
		return search.Query{}, "", fmt.Errorf("查询参数不合法：%s", err.Error())
	}

	// software 原样回显请求里的软件名（不做 trim，保留调用方给的内容）。
	return q, merged.Get(search.ParamSoftwareName), nil
}

// newSearchResponse 把检索结果转成对外响应。
//
// softwareName 是请求里的 software_name 原样回显（没有则为空串）。
func newSearchResponse(res search.Result, softwareName string) searchResponse {
	items := make([]searchItemView, 0, len(res.Items))
	for _, it := range res.Items {
		// source_ids 必须是空数组而不是 null。
		sourceIDs := make([]string, 0, len(it.SourceIDs))
		sourceIDs = append(sourceIDs, it.SourceIDs...)

		// sources / ref_urls 同样必须是空数组而不是 null。
		sources := make([]searchSourceView, 0, len(it.Sources))
		for _, ref := range it.Sources {
			sources = append(sources, searchSourceView{
				Source:   ref.Source,
				SourceID: ref.SourceID,
			})
		}
		refURLs := make([]string, 0, len(it.RefURLs))
		refURLs = append(refURLs, it.RefURLs...)

		item := searchItemView{
			PrimaryID:    it.PrimaryID,
			Title:        it.Title,
			Severity:     it.Severity,
			Status:       it.Status,
			VersionMatch: it.VersionMatch,
			SourceIDs:    sourceIDs,
			Sources:      sources,
			RefURLs:      refURLs,
			Description:  it.Description,
			CVSSV3Score:  it.CVSSV3Score,
			Software:     softwareName,
		}
		if it.PublishedAt != nil {
			// 时间统一按 RFC3339 输出（秒级精度）。
			ts := it.PublishedAt.UTC().Format(time.RFC3339)
			item.PublishedAt = &ts
		}
		items = append(items, item)
	}

	return searchResponse{
		Items:             items,
		Total:             res.Total,
		Page:              res.Page,
		PageSize:          res.PageSize,
		EnhancementStatus: res.EnhancementStatus,
		Degraded:          res.Degraded,
		DegradedReason:    res.DegradedReason,
	}
}
