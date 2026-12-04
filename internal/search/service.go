// Package search 提供纯工程检索服务（结构化检索）。
//
// 本包只做"不依赖任何外部模型"的确定性检索：别名扩展 + trigram 相似度 +
// 版本区间判定 + 排序分页。语义检索（向量）与 Rerank 在 M2 引入，
// 届时由本包返回的 Result.EnhancementStatus / Degraded / DegradedReason 表达。
//
// 关键口径（见 docs/superpowers/plans/2026-12-04-diting-m1-backend.md Task 12）：
//   - 版本过滤必须走 version.Match，不得另写一套字符串判定；
//   - version.Match 返回 KindNone → 过滤掉该受影响产品行；
//     返回 KindUnknown → 保留且不过滤（宁不过滤不误过滤）。
package search

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/version"
)

// 检索阈值。
const (
	// aliasSimilarityThreshold 别名表 trigram 相似度阈值。
	aliasSimilarityThreshold = 0.3
	// productSimilarityThreshold 受影响产品名 trigram 相似度阈值。
	productSimilarityThreshold = 0.3
	// keywordSimilarityThreshold 标题+描述的 trigram 相似度阈值。
	keywordSimilarityThreshold = 0.15
)

// 分页默认值与上限。
const (
	defaultPageSize = 20
	maxPageSize     = 100
)

// 排序方式。
const (
	SortCVSS         = "cvss"
	SortPublishedDes = "published_desc"
	SortPublishedAsc = "published_asc"
	SortType         = "type"
)

// ErrEmptyQuery 查询条件为空：software_name 与 keyword 都未提供。
var ErrEmptyQuery = errors.New("查询条件为空：software_name 与 keyword 至少需要提供一个")

// Query 是一次结构化检索的入参。
type Query struct {
	// SoftwareName 产品名（可命中别名表）。
	SoftwareName string
	// Version 目标版本（可空；为空时不做版本过滤）。
	Version string
	// Keyword 标题/描述关键词（可空）。
	Keyword string
	// Sort 排序方式：cvss（默认）/ published_desc / published_asc / type。
	Sort string
	// Page 页码，从 1 开始；<=0 视为 1。
	Page int
	// PageSize 每页条数；<=0 视为 20，>100 截断为 100。
	PageSize int
	// IncludeWithdrawn 为真时同时返回 withdrawn / rejected 记录。
	IncludeWithdrawn bool
}

// Item 是一条检索结果。
//
// JSON 字段名与 MCP 工具声明的 outputSchema 保持一致（snake_case），
// 这样 structuredContent 才能与 schema 对齐。
type Item struct {
	PrimaryID    string     `json:"primary_id"`
	Title        string     `json:"title"`
	Severity     string     `json:"severity"`
	CVSSV3Score  *float64   `json:"cvss_v3_score,omitempty"`
	PublishedAt  *time.Time `json:"published_at,omitempty"`
	Status       string     `json:"status"`
	VersionMatch string     `json:"version_match"`
	SourceIDs    []string   `json:"source_ids"`
	Description  string     `json:"description,omitempty"`
}

// Result 是一次检索的结果。
type Result struct {
	Items             []Item `json:"items"`
	Total             int64  `json:"total"`
	Page              int    `json:"page"`
	PageSize          int    `json:"page_size"`
	EnhancementStatus string `json:"enhancement_status"`
	Degraded          bool   `json:"degraded"`
	DegradedReason    string `json:"degraded_reason"`
}

// Service 结构化检索服务。
type Service struct {
	pool *pgxpool.Pool
}

// New 构造检索服务。
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// Search 执行一次结构化检索。
func (s *Service) Search(ctx context.Context, q Query) (Result, error) {
	if s == nil || s.pool == nil {
		return Result{}, errors.New("检索服务未初始化")
	}

	softwareName := strings.TrimSpace(q.SoftwareName)
	keyword := strings.TrimSpace(q.Keyword)
	if softwareName == "" && keyword == "" {
		return Result{}, ErrEmptyQuery
	}

	page, pageSize := normalizePaging(q.Page, q.PageSize)
	sort := normalizeSort(q.Sort)

	// 1) 产品候选 → 受影响产品 → 漏洞集合；2) 版本判定在应用层做（必须走 version.Match）。
	allowed, kinds, err := s.matchByProduct(ctx, softwareName, strings.TrimSpace(q.Version))
	if err != nil {
		return Result{}, err
	}

	where, args := s.buildFilter(allowed, keyword, q.IncludeWithdrawn)

	// Total 单独统计，与分页列表使用同一组过滤条件。
	var total int64
	countSQL := `SELECT count(*) FROM vulnerabilities v WHERE ` + where
	if err := s.pool.QueryRow(ctx, countSQL, args...).Scan(&total); err != nil {
		return Result{}, fmt.Errorf("统计检索结果失败：%w", err)
	}

	// 列表：排序 + 分页在 SQL 内完成。
	listSQL := `SELECT v.id::text, v.primary_id, v.title, v.severity, v.cvss_v3_score,
		v.published_at, v.status, v.description
		FROM vulnerabilities v WHERE ` + where + ` ORDER BY ` + orderByClause(sort) +
		` LIMIT $` + strconv.Itoa(len(args)+1) + ` OFFSET $` + strconv.Itoa(len(args)+2)

	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	rows, err := s.pool.Query(ctx, listSQL, listArgs...)
	if err != nil {
		return Result{}, fmt.Errorf("执行检索失败：%w", err)
	}
	defer rows.Close()

	items := make([]Item, 0, pageSize)
	vulnIDs := make([]string, 0, pageSize)
	for rows.Next() {
		var (
			vulnID    string
			it        Item
			severity  *string
			score     *float64
			published *time.Time
		)
		if err := rows.Scan(&vulnID, &it.PrimaryID, &it.Title, &severity, &score,
			&published, &it.Status, &it.Description); err != nil {
			return Result{}, fmt.Errorf("读取检索结果失败：%w", err)
		}
		if severity != nil {
			it.Severity = *severity
		}
		it.CVSSV3Score = score
		it.PublishedAt = published
		it.SourceIDs = []string{}
		it.VersionMatch = string(version.KindUnknown)
		if k, ok := kinds[vulnID]; ok && k != "" {
			it.VersionMatch = k
		}
		items = append(items, it)
		vulnIDs = append(vulnIDs, vulnID)
	}
	if err := rows.Err(); err != nil {
		return Result{}, fmt.Errorf("读取检索结果失败：%w", err)
	}

	// 聚合来源 ID：一条漏洞可能有多个来源记录。
	if len(vulnIDs) > 0 {
		srcRows, err := s.pool.Query(ctx,
			`SELECT vulnerability_id::text, source_id FROM vulnerability_sources
			 WHERE vulnerability_id::text = ANY($1) ORDER BY source, source_id`, vulnIDs)
		if err != nil {
			return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		defer srcRows.Close()
		byID := make(map[string][]string, len(vulnIDs))
		for srcRows.Next() {
			var vid, sid string
			if err := srcRows.Scan(&vid, &sid); err != nil {
				return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
			}
			byID[vid] = append(byID[vid], sid)
		}
		if err := srcRows.Err(); err != nil {
			return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		for i := range items {
			if srcs, ok := byID[vulnIDs[i]]; ok && len(srcs) > 0 {
				items[i].SourceIDs = srcs
			}
		}
	}

	return Result{
		Items:             items,
		Total:             total,
		Page:              page,
		PageSize:          pageSize,
		EnhancementStatus: "none",
		Degraded:          false,
		DegradedReason:    "",
	}, nil
}

// Get 按主键或规范 ID 查询单条漏洞。
//
// id 可以是 vulnerabilities.primary_id（如 CVE-2024-0001）或内部 UUID。
// 不存在时返回 (Item{}, false, nil)。
func (s *Service) Get(ctx context.Context, id string) (Item, bool, error) {
	if s == nil || s.pool == nil {
		return Item{}, false, errors.New("检索服务未初始化")
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return Item{}, false, nil
	}

	var (
		it        Item
		severity  *string
		score     *float64
		published *time.Time
		vulnID    string
	)
	err := s.pool.QueryRow(ctx,
		`SELECT v.id::text, v.primary_id, v.title, v.severity, v.cvss_v3_score,
			v.published_at, v.status, v.description
		 FROM vulnerabilities v
		 WHERE v.primary_id = $1 OR v.id::text = $1`, id).
		Scan(&vulnID, &it.PrimaryID, &it.Title, &severity, &score, &published,
			&it.Status, &it.Description)
	if errors.Is(err, pgx.ErrNoRows) {
		return Item{}, false, nil
	}
	if err != nil {
		return Item{}, false, fmt.Errorf("查询漏洞失败：%w", err)
	}
	if severity != nil {
		it.Severity = *severity
	}
	it.CVSSV3Score = score
	it.PublishedAt = published
	it.SourceIDs = []string{}

	rows, err := s.pool.Query(ctx,
		`SELECT source_id FROM vulnerability_sources WHERE vulnerability_id::text = $1
		 ORDER BY source, source_id`, vulnID)
	if err != nil {
		return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		it.SourceIDs = append(it.SourceIDs, sid)
	}
	if err := rows.Err(); err != nil {
		return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
	}
	return it, true, nil
}

// matchByProduct 按产品名查出候选漏洞集合与各自的版本命中类型。
//
// 返回值：
//   - allowed：命中产品且通过版本判定的漏洞 ID 集合（nil 表示"未按产品过滤"）；
//   - kinds：漏洞 ID → 版本命中类型（exact / range / unknown）。
//
// 未提供软件名时 allowed 为 nil，调用方不做产品维度的过滤。
func (s *Service) matchByProduct(ctx context.Context, softwareName, queryVersion string) (map[string]bool, map[string]string, error) {
	if softwareName == "" {
		return nil, map[string]string{}, nil
	}

	// 别名归一口径与 product_aliases.alias_norm 一致（lower + 去空白与分隔符）；
	// 产品名归一口径与 affected_products.product 一致（lower + 去空白）。
	aliasKey := domain.NormalizeAlias(softwareName)
	productKey := domain.NormalizeProduct(softwareName)

	// 候选产品 = 别名表命中；别名表没命中时退回受影响产品名的 trigram 相似度。
	const candidateSQL = `
		WITH alias_hit AS (
			SELECT DISTINCT vendor, product FROM product_aliases
			 WHERE alias_norm = $1 OR alias_norm = $2
			    OR similarity(alias_norm, $1) > $3
		),
		product_hit AS (
			SELECT DISTINCT vendor, product FROM affected_products
			 WHERE product = $2 OR similarity(product, $2) > $4
		),
		cand AS (
			SELECT vendor, product FROM alias_hit
			UNION
			SELECT vendor, product FROM product_hit
			 WHERE NOT EXISTS (SELECT 1 FROM alias_hit)
		)
		SELECT ap.vulnerability_id::text, ap.vendor, ap.product, ap.range_kind,
		       ap.version_start, ap.version_start_exclusive, ap.version_end,
		       ap.version_end_inclusive, ap.version_exact, ap.last_affected
		  FROM affected_products ap
		  JOIN cand c
		    ON ap.product = c.product
		   AND coalesce(ap.vendor, '') = coalesce(c.vendor, '')`

	rows, err := s.pool.Query(ctx, candidateSQL,
		aliasKey, productKey, aliasSimilarityThreshold, productSimilarityThreshold)
	if err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	defer rows.Close()

	// 按漏洞聚合受影响产品，逐条做版本判定。
	type productRows struct {
		rows []domain.AffectedProduct
	}
	byVuln := map[string]*productRows{}
	for rows.Next() {
		var (
			vulnID         string
			p              domain.AffectedProduct
			rangeKind      string
			versionStart   *string
			versionEnd     *string
			versionExact   *string
			lastAffected   *string
			startExclusive bool
			endInclusive   bool
		)
		if err := rows.Scan(&vulnID, &p.Vendor, &p.Product, &rangeKind,
			&versionStart, &startExclusive, &versionEnd, &endInclusive,
			&versionExact, &lastAffected); err != nil {
			return nil, nil, fmt.Errorf("读取产品候选失败：%w", err)
		}
		p.RangeKind = rangeKind
		p.VersionStartExclusive = startExclusive
		p.VersionEndInclusive = endInclusive
		if versionStart != nil {
			p.VersionStart = *versionStart
		}
		if versionEnd != nil {
			p.VersionEnd = *versionEnd
		}
		if versionExact != nil {
			p.VersionExact = *versionExact
		}
		if lastAffected != nil {
			p.LastAffected = *lastAffected
		}
		entry, ok := byVuln[vulnID]
		if !ok {
			entry = &productRows{}
			byVuln[vulnID] = entry
		}
		entry.rows = append(entry.rows, p)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("读取产品候选失败：%w", err)
	}

	allowed := make(map[string]bool, len(byVuln))
	kinds := make(map[string]string, len(byVuln))
	for vulnID, entry := range byVuln {
		best, keep := classifyVersion(queryVersion, entry.rows)
		if !keep {
			continue
		}
		allowed[vulnID] = true
		kinds[vulnID] = best
	}
	return allowed, kinds, nil
}

// classifyVersion 对同一漏洞的多条受影响产品做版本判定。
//
// 判定规则（严格按 version.Match 的 Kind 分派）：
//   - 任一条命中 exact → 版本命中类型为 exact；
//   - 否则任一条命中 range → range；
//   - 否则任一条为 unknown → unknown（保留，不过滤）；
//   - 全部为 none → 明确不匹配，丢弃该漏洞。
//
// 未提供查询版本时不做版本过滤，整体按 unknown 保留。
func classifyVersion(queryVersion string, products []domain.AffectedProduct) (string, bool) {
	if strings.TrimSpace(queryVersion) == "" {
		return string(version.KindUnknown), true
	}
	best := version.KindNone
	for _, p := range products {
		kind, _ := version.Match(queryVersion, p)
		switch kind {
		case version.KindExact:
			return string(version.KindExact), true
		case version.KindRange:
			best = version.KindRange
		case version.KindUnknown:
			if best != version.KindRange {
				best = version.KindUnknown
			}
		}
	}
	if best == version.KindNone {
		return "", false
	}
	return string(best), true
}

// buildFilter 组装 WHERE 子句与参数。
//
// allowed 为 nil 表示不做产品维度过滤；非 nil 时只保留其中的漏洞。
func (s *Service) buildFilter(allowed map[string]bool, keyword string, includeWithdrawn bool) (string, []any) {
	clauses := []string{"TRUE"}
	args := []any{}

	if allowed != nil {
		ids := make([]string, 0, len(allowed))
		for id := range allowed {
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			// 产品候选被版本判定全部过滤掉 → 结果必为空。
			clauses = append(clauses, "FALSE")
		} else {
			args = append(args, ids)
			clauses = append(clauses, fmt.Sprintf("v.id::text = ANY($%d)", len(args)))
		}
	}

	if !includeWithdrawn {
		clauses = append(clauses, "v.status = 'active'")
	}

	if keyword != "" {
		args = append(args, keyword)
		// 必须复用 idx_vuln_text_trgm 的表达式索引，否则退化成 Seq Scan。
		clauses = append(clauses, fmt.Sprintf(
			"similarity((coalesce(v.title,'') || ' ' || coalesce(v.description,'')), $%d) > $%d",
			len(args), len(args)+1))
		args = append(args, keywordSimilarityThreshold)
	}

	return strings.Join(clauses, " AND "), args
}

// orderByClause 返回排序子句。
//
// 空值语义（计划强制约束 6）：
//   - cvss_v3_score 为空排最后；
//   - published_at 为空升序时排最前、降序时排最后。
func orderByClause(sort string) string {
	switch sort {
	case SortPublishedDes:
		return `v.published_at DESC NULLS LAST, v.cvss_v3_score DESC NULLS LAST, v.primary_id ASC`
	case SortPublishedAsc:
		return `v.published_at ASC NULLS FIRST, v.cvss_v3_score DESC NULLS LAST, v.primary_id ASC`
	case SortType:
		return `v.vuln_type ASC NULLS LAST, v.cvss_v3_score DESC NULLS LAST, v.primary_id ASC`
	default:
		return `v.cvss_v3_score DESC NULLS LAST, v.published_at DESC NULLS LAST, v.primary_id ASC`
	}
}

// normalizePaging 归一化分页参数。
func normalizePaging(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = defaultPageSize
	}
	if pageSize > maxPageSize {
		pageSize = maxPageSize
	}
	return page, pageSize
}

// normalizeSort 归一化排序方式，未识别取值一律按默认（cvss）处理。
func normalizeSort(sort string) string {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case SortCVSS:
		return SortCVSS
	case SortPublishedDes:
		return SortPublishedDes
	case SortPublishedAsc:
		return SortPublishedAsc
	case SortType:
		return SortType
	default:
		return SortCVSS
	}
}
