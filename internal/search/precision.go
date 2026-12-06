// 高精度检索管线（spec §6）。
//
// 这条管线专供 MCP 的 search_vulnerabilities 使用，与既有的 Search/Result
// （HTTP API 与前端）**并存且互不影响**：
//
//	既有 Search：先分页再排序，语义只作补充召回，关键词是硬性 AND 过滤。
//	本管线：先圈死「产品硬范围」，再在范围内多路召回（产品 / 关键词 / 向量）
//	        → RRF 融合 → cross-encoder 重排 → 最多 20 条最匹配的结果。
//
// 关键口径：
//   - 产品范围**三级解析**：精确别名 → 归一产品名 → pg_trgm 模糊；
//     三级全落空就返回空（不做全库近似兜底）。
//   - 关键词**不是硬门槛**：它只做排序信号与语义/重排的查询语境。
//   - 版本判定只走 version.Match：明确不命中排除、无法判定保留。
//   - 降级不失败：向量 / 重排不可用时照常返回结构化结果，只是排序退化。
package search

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/version"
	"github.com/jackc/pgx/v5"
)

// 管线参数（spec §6.4.1 / §6.5 / §6.6 / §6.7）。
const (
	// precisionPoolLimit 是候选池上限：池子太大时重排与向量阶段的代价不可控。
	precisionPoolLimit = 500
	// precisionRerankTop 是送进重排模型的候选条数上限。
	precisionRerankTop = 50
	// precisionMaxItems 是最终返回条数上限（spec G3）。
	precisionMaxItems = 20
	// precisionRRFK 是 RRF 融合常数 k（标准取值 60）。
	precisionRRFK = 60
	// precisionFuzzyThreshold 是 L3 模糊产品匹配的相似度阈值。
	precisionFuzzyThreshold = 0.60
	// precisionFuzzyMargin 是 L3 歧义否决阈值：最高分与次高分之差小于它就不采纳。
	precisionFuzzyMargin = 0.10
	// precisionFuzzyCandidateLimit 是模糊候选产品名的取数上限。
	precisionFuzzyCandidateLimit = 10
	// precisionHintLimit 是"未收录"时给出的候选名条数。
	precisionHintLimit = 3
	// precisionSupplementMax 是范围外补充的条数上限。
	precisionSupplementMax = 3
	// precisionSupplementRerankMin 是范围外补充的重排分下限。
	precisionSupplementRerankMin = 0.8
	// precisionSupplementSimMin 是范围外补充的语义相似度下限。
	precisionSupplementSimMin = 0.75
)

// result reason 闭集（spec §6.8）。
const (
	// PrecisionReasonOK 表示有结果。
	PrecisionReasonOK = "ok"
	// PrecisionReasonNoMatchForProduct 表示产品在库但无命中条目（含三项参数全空）。
	PrecisionReasonNoMatchForProduct = "no_match_for_product"
	// PrecisionReasonVersionNotAffected 表示产品在库、但版本判定全部排除。
	PrecisionReasonVersionNotAffected = "version_not_affected"
	// PrecisionReasonProductUnresolved 表示三级产品解析全部落空。
	PrecisionReasonProductUnresolved = "product_unresolved"
	// PrecisionReasonAmbiguousProduct 表示 L3 模糊匹配歧义。
	PrecisionReasonAmbiguousProduct = "ambiguous_product"
)

// 条目的范围标记（spec §5.3）。
const (
	// PrecisionScopeInScope 表示条目确实登记在该产品的受影响范围内。
	PrecisionScopeInScope = "in_scope"
	// PrecisionScopeOutOfScopeSupplement 表示条目是范围外补充线索。
	PrecisionScopeOutOfScopeSupplement = "out_of_scope_supplement"
)

// 召回通道名（写进 items[].matched_by）。
const (
	precisionChannelProduct  = "product"
	precisionChannelKeyword  = "keyword"
	precisionChannelSemantic = "semantic"
)

// 产品解析命中级别（写进 _meta 的 product_match）。
const (
	precisionLevelAlias   = "alias"
	precisionLevelProduct = "product"
	precisionLevelTrigram = "trigram"
)

// PrecisionQuery 是高精度检索管线的入参。
type PrecisionQuery struct {
	// SoftwareName 是软件名，走三级产品解析。
	SoftwareName string
	// Version 是软件版本，走 version.Match 判定。
	Version string
	// Keyword 是「其他」：一段相关文字（软件名补充、描述、漏洞现象）。
	// 它既做排序信号，又做语义/重排的查询语境，但**不扩大产品范围**。
	Keyword string
}

// PrecisionItem 是一条高精度检索结果。
//
// JSON 字段名与 MCP 工具声明的 outputSchema 保持一致（snake_case）。
type PrecisionItem struct {
	PrimaryID    string      `json:"primary_id"`
	Title        string      `json:"title"`
	Severity     string      `json:"severity"`
	CVSSV3Score  *float64    `json:"cvss_v3_score"`
	PublishedAt  *time.Time  `json:"published_at"`
	Status       string      `json:"status"`
	VersionMatch string      `json:"version_match"`
	Scope        string      `json:"scope"`
	MatchedBy    []string    `json:"matched_by"`
	SourceIDs    []string    `json:"source_ids"`
	Sources      []SourceRef `json:"sources"`
	RefURLs      []string    `json:"ref_urls"`
	Description  string      `json:"description"`
	// PoC 是派生出来的 PoC 信号（恒存在，无信号时为"none"）。
	PoC PoCInfo `json:"poc"`

	// 以下字段只用于排序，不进 JSON。
	rrf         float64
	rerank      *float64
	coverage    float64
	versionRank int
	pocRank     int
}

// PrecisionResult 是一次高精度检索的结果。
type PrecisionResult struct {
	Items    []PrecisionItem `json:"items"`
	Total    int64           `json:"total"`
	Returned int             `json:"returned"`
	Reason   string          `json:"reason"`
	Message  string          `json:"message"`

	// 以下字段不进 JSON，供 MCP 的 _meta 与内部日志使用。
	PoolTruncated     bool   `json:"-"`
	ScopeSupplemented bool   `json:"-"`
	ProductMatch      string `json:"-"`
	EnhancementStatus string `json:"-"`
	Degraded          bool   `json:"-"`
	DegradedReason    string `json:"-"`
}

// precisionProduct 是产品解析的结果。
type precisionProduct struct {
	// status 为 resolved / unresolved / ambiguous。
	status string
	// level 是命中级别（alias / product / trigram）。
	level string
	// vendors / products 是候选的 (vendor, product) 配对，下标一一对应。
	vendors  []string
	products []string
	// candidates 是候选产品名（歧义提示或未收录时的排查线索），不进 items。
	candidates []string
}

// 产品解析状态取值。
const (
	precisionProductResolved   = "resolved"
	precisionProductUnresolved = "unresolved"
	precisionProductAmbiguous  = "ambiguous"
)

// SearchPrecision 执行一次高精度检索。
//
// 返回值里的 Items 恒为非 nil 切片（没有命中就是空数组，不是 null）。
func (s *Service) SearchPrecision(ctx context.Context, q PrecisionQuery) (PrecisionResult, error) {
	res := PrecisionResult{
		Items:             []PrecisionItem{},
		Reason:            PrecisionReasonOK,
		EnhancementStatus: EnhancementNone,
	}
	if s == nil || s.pool == nil {
		return res, errors.New("检索服务未初始化")
	}

	name := strings.TrimSpace(q.SoftwareName)
	ver := strings.TrimSpace(q.Version)
	keyword := strings.TrimSpace(q.Keyword)

	// 步骤① 入参归一：三项全空直接返回空结果（不退回"最近更新"）。
	if name == "" && ver == "" && keyword == "" {
		res.Reason = PrecisionReasonNoMatchForProduct
		res.Message = "未提供任何检索条件"
		return res, nil
	}

	// 只有版本、没有软件名时无法确定范围（版本判定要依附于产品）。
	if name == "" && keyword == "" {
		res.Reason = PrecisionReasonNoMatchForProduct
		res.Message = "未提供软件名，无法确定检索范围"
		return res, nil
	}

	// 步骤② 产品解析：只有给了软件名才圈范围。
	var prod *precisionProduct
	if name != "" {
		var err error
		prod, err = s.resolvePrecisionProduct(ctx, name)
		if err != nil {
			return res, err
		}
		switch prod.status {
		case precisionProductUnresolved:
			res.Reason = PrecisionReasonProductUnresolved
			res.Message = fmt.Sprintf("软件 %s 未收录于漏洞库，无法确定受影响范围", name)
			if len(prod.candidates) > 0 {
				res.Message += "；库内名称最接近的候选：" +
					strings.Join(prod.candidates, "、") + "（候选，建议核对）"
			}
			return res, nil
		case precisionProductAmbiguous:
			res.Reason = PrecisionReasonAmbiguousProduct
			res.Message = fmt.Sprintf("软件 %s 匹配到多个候选产品，请给出更精确的名称", name)
			if len(prod.candidates) > 0 {
				res.Message += "：" + strings.Join(prod.candidates, "、")
			}
			return res, nil
		}
		res.ProductMatch = prod.level
	}

	// 步骤③ 版本判定 + 硬范围。
	scope := &productScope{}
	if prod != nil {
		var err error
		scope, err = s.scopeFromCandidates(ctx, prod.vendors, prod.products, ver)
		if err != nil {
			return res, err
		}
	}

	// 步骤④ 硬范围召回（候选池）。
	pool, total, err := s.precisionPool(ctx, scope, keyword, scope.filter == false)
	if err != nil {
		return res, err
	}
	res.Total = total
	if total > int64(len(pool)) {
		res.PoolTruncated = true
	}

	if len(pool) == 0 {
		return s.emptyPrecisionResult(ctx, res, prod, name, ver, q)
	}

	// 步骤⑤ 多路打分 + RRF 融合。
	items, degraded := s.scorePrecisionItems(ctx, pool, keyword, q)
	markPrecisionDegraded(&res, degraded)
	if degraded == "" && s.embedder != nil {
		res.EnhancementStatus = EnhancementEmbedding
	}

	// 步骤⑥ 重排精排 + 排序键 + 截断。
	items, rerankDegraded := s.rerankPrecisionItems(ctx, items, q)
	markPrecisionDegraded(&res, rerankDegraded)
	if rerankDegraded == "" && s.reranker != nil {
		res.EnhancementStatus = EnhancementEmbeddingRerank
	}
	orderPrecisionItems(items, itemsHaveRerank(items), containsExploitIntent(keyword))

	if len(items) > precisionMaxItems {
		items = items[:precisionMaxItems]
	}
	res.Items = items
	res.Returned = len(items)
	res.Reason = PrecisionReasonOK

	// 步骤⑦ PoC 派生（只对最终返回的条目）。
	if err := s.fillPrecisionPoC(ctx, items); err != nil {
		return res, err
	}
	return res, nil
}

// markPrecisionDegraded 记录降级原因（只保留第一个原因，与既有 markDegraded 口径一致）。
func markPrecisionDegraded(res *PrecisionResult, reason string) {
	if reason == "" || res.Degraded {
		return
	}
	res.Degraded = true
	res.DegradedReason = reason
}

// emptyPrecisionResult 处理「候选池为空」的情形：区分原因，并尝试范围外补充。
func (s *Service) emptyPrecisionResult(
	ctx context.Context,
	res PrecisionResult,
	prod *precisionProduct,
	name, ver string,
	q PrecisionQuery,
) (PrecisionResult, error) {
	reason := PrecisionReasonNoMatchForProduct
	message := "检索条件下没有匹配的漏洞"

	if prod != nil {
		affected, err := s.countAffectedProducts(ctx, prod.vendors, prod.products)
		if err != nil {
			return res, err
		}
		if affected > 0 && ver != "" && version.Parseable(ver) {
			reason = PrecisionReasonVersionNotAffected
			message = fmt.Sprintf("软件 %s 的已知漏洞均不涉及版本 %s", name, ver)
		} else {
			message = fmt.Sprintf("软件 %s 在漏洞库中暂无收录的漏洞", name)
		}

		// 范围外补充：最多 3 条强标注的线索（spec §4.2）。
		supplement, err := s.supplementPrecision(ctx, q)
		if err == nil && len(supplement) > 0 {
			if err := s.fillPrecisionPoC(ctx, supplement); err != nil {
				return res, err
			}
			res.Items = supplement
			res.Returned = len(supplement)
			res.ScopeSupplemented = true
			res.Reason = reason
			res.Message = message + "；以下条目未在库中登记该产品，仅作线索提供"
			return res, nil
		}
	}

	res.Reason = reason
	res.Message = message
	return res, nil
}

// resolvePrecisionProduct 三级产品解析：精确别名 → 归一产品名 → trigram 模糊。
func (s *Service) resolvePrecisionProduct(ctx context.Context, name string) (*precisionProduct, error) {
	aliasKey := domain.NormalizeAlias(name)
	productKey := domain.NormalizeProduct(name)

	// L1 精确别名。
	vendors, products, err := s.exactProductPairs(ctx,
		`SELECT DISTINCT vendor, product FROM product_aliases
		  WHERE alias_norm = $1 OR alias_norm = $2`, aliasKey, productKey)
	if err != nil {
		return nil, err
	}
	if len(vendors) > 0 {
		return &precisionProduct{
			status:   precisionProductResolved,
			level:    precisionLevelAlias,
			vendors:  vendors,
			products: products,
		}, nil
	}

	// L2 归一产品名。
	vendors, products, err = s.exactProductPairs(ctx,
		`SELECT DISTINCT vendor, product FROM affected_products WHERE product = $1`, productKey)
	if err != nil {
		return nil, err
	}
	if len(vendors) > 0 {
		return &precisionProduct{
			status:   precisionProductResolved,
			level:    precisionLevelProduct,
			vendors:  vendors,
			products: products,
		}, nil
	}

	// L3 模糊匹配（pg_trgm）。
	cands, err := s.fuzzyProductCandidates(ctx, name, aliasKey, productKey)
	if err != nil {
		return nil, err
	}
	if len(cands) == 0 || cands[0].score < precisionFuzzyThreshold {
		hints, err := s.similarProductNames(ctx, name, precisionHintLimit)
		if err != nil {
			return nil, err
		}
		return &precisionProduct{status: precisionProductUnresolved, candidates: hints}, nil
	}
	if len(cands) > 1 && cands[0].score-cands[1].score < precisionFuzzyMargin {
		names := make([]string, 0, len(cands))
		for _, c := range cands {
			names = append(names, c.name)
		}
		return &precisionProduct{status: precisionProductAmbiguous, candidates: names}, nil
	}

	best := cands[0]
	names := make([]string, 0, len(cands))
	for _, c := range cands {
		names = append(names, c.name)
	}
	return &precisionProduct{
		status:     precisionProductResolved,
		level:      precisionLevelTrigram,
		vendors:    best.vendors,
		products:   []string{best.name},
		candidates: names,
	}, nil
}

// fuzzyProductCandidate 是一个模糊候选产品。
type fuzzyProductCandidate struct {
	name    string
	score   float64
	vendors []string
}

// fuzzyProductCandidates 取模糊候选产品（按相似度降序）。
//
// 分别在别名表与受影响产品表上取候选，按**产品名**归并后取最高分：
// 别名表里的同一个产品可能有多个别名写法，不归并会把"同一个产品"误判成歧义。
func (s *Service) fuzzyProductCandidates(ctx context.Context, name, aliasKey, productKey string) ([]fuzzyProductCandidate, error) {
	merged := map[string]*fuzzyProductCandidate{}
	order := []string{}

	add := func(cand fuzzyProductCandidate) {
		existing, ok := merged[cand.name]
		if !ok {
			cp := cand
			merged[cand.name] = &cp
			order = append(order, cand.name)
			return
		}
		if cand.score > existing.score {
			existing.score = cand.score
		}
		existing.vendors = mergeUnique(existing.vendors, cand.vendors)
	}

	keys := []string{name, aliasKey, productKey}
	for _, key := range keys {
		if key == "" {
			continue
		}
		// 相似度在子查询里算，外层再按产品名归并：
		// 别名表里同一个产品有多个别名写法，直接按 alias_norm 分组会把
		// 「同一个产品」误判成多个候选。
		rows, err := s.queryFuzzyCandidates(ctx,
			`SELECT product, max(sim) AS sim, array_agg(DISTINCT vendor)
			   FROM (
			     SELECT product, vendor,
			            GREATEST(similarity(product,$1), similarity(product,$2), similarity(product,$3)) AS sim
			       FROM affected_products
			      WHERE product % $1
			   ) t
			  GROUP BY product
			  LIMIT $4`, key, aliasKey, productKey, precisionFuzzyCandidateLimit)
		if err != nil {
			return nil, err
		}
		for _, c := range rows {
			add(c)
		}
		rows, err = s.queryFuzzyCandidates(ctx,
			`SELECT product, max(sim) AS sim, array_agg(DISTINCT vendor)
			   FROM (
			     SELECT product, vendor,
			            GREATEST(similarity(alias_norm,$1), similarity(alias_norm,$2), similarity(alias_norm,$3)) AS sim
			       FROM product_aliases
			      WHERE alias_norm % $1
			   ) t
			  GROUP BY product
			  LIMIT $4`, key, aliasKey, productKey, precisionFuzzyCandidateLimit)
		if err != nil {
			return nil, err
		}
		for _, c := range rows {
			add(c)
		}
	}

	out := make([]fuzzyProductCandidate, 0, len(order))
	for _, n := range order {
		c := merged[n]
		out = append(out, fuzzyProductCandidate{name: c.name, score: c.score, vendors: c.vendors})
	}
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].score != out[b].score {
			return out[a].score > out[b].score
		}
		return out[a].name < out[b].name
	})
	return out, nil
}

// queryFuzzyCandidates 在会话内把 trigram 阈值设成 0.60 后跑模糊查询。
func (s *Service) queryFuzzyCandidates(ctx context.Context, sql string, args ...any) ([]fuzzyProductCandidate, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, fmt.Sprintf(
		"SET LOCAL pg_trgm.similarity_threshold = %v", precisionFuzzyThreshold)); err != nil {
		return nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	defer rows.Close()

	var out []fuzzyProductCandidate
	for rows.Next() {
		var (
			c       fuzzyProductCandidate
			vendors []string
		)
		if err := rows.Scan(&c.name, &c.score, &vendors); err != nil {
			return nil, fmt.Errorf("读取产品候选失败：%w", err)
		}
		c.vendors = vendors
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取产品候选失败：%w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	return out, nil
}

// similarProductNames 取与给定名称最接近的库内产品名（排查线索用，不进结果）。
func (s *Service) similarProductNames(ctx context.Context, name string, limit int) ([]string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询候选产品名失败：%w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL pg_trgm.similarity_threshold = 0.3"); err != nil {
		return nil, fmt.Errorf("查询候选产品名失败：%w", err)
	}

	seen := map[string]struct{}{}
	names := make([]string, 0, limit)

	collect := func(rows pgx.Rows) error {
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				return fmt.Errorf("读取候选产品名失败：%w", err)
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			names = append(names, n)
		}
		return rows.Err()
	}

	rows, err := tx.Query(ctx,
		`SELECT product FROM affected_products WHERE product % $1 GROUP BY product LIMIT $2`,
		name, limit)
	if err != nil {
		return nil, fmt.Errorf("查询候选产品名失败：%w", err)
	}
	err = collect(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}

	if len(names) < limit {
		rows, err = tx.Query(ctx,
			`SELECT coalesce(nullif(alias_display,''), alias_norm) FROM product_aliases
			  WHERE alias_norm % $1 GROUP BY alias_norm, alias_display LIMIT $2`,
			name, limit)
		if err != nil {
			return nil, fmt.Errorf("查询候选产品名失败：%w", err)
		}
		err = collect(rows)
		rows.Close()
		if err != nil {
			return nil, err
		}
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("查询候选产品名失败：%w", err)
	}
	return names, nil
}

// exactProductPairs 精确查 (vendor, product) 配对。
func (s *Service) exactProductPairs(ctx context.Context, sql string, args ...any) ([]string, []string, error) {
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	defer rows.Close()
	return scanProductPairs(rows)
}

// countAffectedProducts 统计候选产品下的受影响产品行数（区分"没漏洞"与"版本不匹配"）。
func (s *Service) countAffectedProducts(ctx context.Context, vendors, products []string) (int64, error) {
	if len(vendors) == 0 {
		return 0, nil
	}
	var n int64
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM affected_products ap
		  JOIN unnest($1::text[], $2::text[]) AS c(vendor, product)
		    ON ap.vendor = c.vendor AND ap.product = c.product`,
		vendors, products).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("统计受影响产品失败：%w", err)
	}
	return n, nil
}

// poolEntry 是候选池里的一条漏洞。
type poolEntry struct {
	id          string
	primaryID   string
	title       string
	severity    string
	cvss        *float64
	published   *time.Time
	status      string
	description string
	versionRank int
}

// precisionPool 取候选池（硬范围命中集合的前 N 条）。
//
// keywordScope 为真时（没有软件名、只有关键词），关键词退化为**范围条件**：
// 此时没有产品范围可圈，不加范围限制就会把整库当成候选。
func (s *Service) precisionPool(ctx context.Context, scope *productScope, keyword string, keywordScope bool) ([]poolEntry, int64, error) {
	q := Query{}
	if keywordScope {
		q.Keyword = keyword
	}
	plan, err := s.buildSearchQuery(scope, q, SortPublishedDes, 1, precisionPoolLimit, true)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.pool.Query(ctx, plan.listSQL, plan.listArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("执行检索失败：%w", err)
	}
	defer rows.Close()

	var total int64
	entries := make([]poolEntry, 0, precisionPoolLimit)
	for rows.Next() {
		var (
			e        poolEntry
			title    *string
			severity *string
			desc     *string
			rank     *int
			rowTotal int64
		)
		if err := rows.Scan(&e.id, &e.primaryID, &e.cvss, &e.published, &e.status,
			&title, &severity, &desc, &rank, &rowTotal); err != nil {
			return nil, 0, fmt.Errorf("读取检索结果失败：%w", err)
		}
		total = rowTotal
		if title != nil {
			e.title = *title
		}
		if severity != nil {
			e.severity = *severity
		}
		if desc != nil {
			e.description = *desc
		}
		if rank != nil {
			e.versionRank = *rank
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("读取检索结果失败：%w", err)
	}

	if plan.countSQL != "" {
		// 关键词范围模式没有窗口列，总数走独立的 count 查询。
		c := s.countHits(ctx, plan)
		if c.err != nil {
			return nil, 0, c.err
		}
		total = c.total
	}
	// 宽列形态的总数由 count(*) OVER () 随每行带回（扫描时已写入 total）。
	return entries, total, nil
}

// scorePrecisionItems 做多路打分与 RRF 融合，返回带排序信号的条目。
//
// 第二个返回值是降级原因（空串表示向量通道正常）。
func (s *Service) scorePrecisionItems(ctx context.Context, pool []poolEntry, keyword string, q PrecisionQuery) ([]PrecisionItem, string) {
	items := make([]PrecisionItem, 0, len(pool))
	index := make(map[string]int, len(pool))

	for _, p := range pool {
		it := PrecisionItem{
			PrimaryID:    p.primaryID,
			Title:        p.title,
			Severity:     p.severity,
			CVSSV3Score:  p.cvss,
			PublishedAt:  p.published,
			Status:       p.status,
			VersionMatch: rankToKind(p.versionRank),
			Scope:        PrecisionScopeInScope,
			MatchedBy:    []string{precisionChannelProduct},
			SourceIDs:    []string{},
			Description:  p.description,
			PoC:          newEmptyPoC(),
			versionRank:  p.versionRank,
		}
		index[p.id] = len(items)
		items = append(items, it)
	}

	// 关键词通道：词覆盖率（命中词数 / 总词数）。
	tokens := keywordTokens(keyword)
	if len(tokens) > 0 {
		for i := range items {
			items[i].coverage = keywordCoverage(items[i].Title+" "+items[i].Description, tokens)
			if items[i].coverage > 0 {
				items[i].MatchedBy = append(items[i].MatchedBy, precisionChannelKeyword)
			}
		}
	}

	// 产品通道名次 = 池内顺序（published_at DESC）。
	productRank := make(map[string]int, len(pool))
	for i, p := range pool {
		productRank[p.id] = i + 1
	}

	// 关键词通道名次 = 覆盖率降序、同覆盖率按发布时间降序。
	keywordRank := make(map[string]int)
	if len(tokens) > 0 {
		ordered := make([]int, 0, len(items))
		for i := range items {
			if items[i].coverage > 0 {
				ordered = append(ordered, i)
			}
		}
		sort.SliceStable(ordered, func(a, b int) bool {
			ia, ib := &items[ordered[a]], &items[ordered[b]]
			if ia.coverage != ib.coverage {
				return ia.coverage > ib.coverage
			}
			return publishedDesc(ia.PublishedAt, ib.PublishedAt)
		})
		for i, idx := range ordered {
			keywordRank[pool[idx].id] = i + 1
		}
	}

	// 语义通道：池内向量召回。
	semanticRank := make(map[string]int)
	cands, err := s.semanticSearchInPool(ctx, poolIDs(pool), semanticQueryText(Query{
		SoftwareName: q.SoftwareName,
		Version:      q.Version,
		Keyword:      q.Keyword,
	}), semanticTopK)
	degraded := ""
	if err != nil {
		degraded = degradedReasonOf(err)
	} else {
		for i, c := range cands {
			semanticRank[c.vulnID] = i + 1
			if idx, ok := index[c.vulnID]; ok {
				items[idx].MatchedBy = append(items[idx].MatchedBy, precisionChannelSemantic)
			}
		}
	}

	// RRF 融合：score = Σ 1/(k + rank_c)。
	for i, p := range pool {
		score := 0.0
		if rank, ok := productRank[p.id]; ok {
			score += 1 / (precisionRRFK + float64(rank))
		}
		if rank, ok := keywordRank[p.id]; ok {
			score += 1 / (precisionRRFK + float64(rank))
		}
		if rank, ok := semanticRank[p.id]; ok {
			score += 1 / (precisionRRFK + float64(rank))
		}
		items[i].rrf = score
	}
	return items, degraded
}

// poolIDs 取候选池的漏洞 ID 列表。
func poolIDs(pool []poolEntry) []string {
	ids := make([]string, 0, len(pool))
	for _, p := range pool {
		ids = append(ids, p.id)
	}
	return ids
}

// keywordCoverage 计算关键词词覆盖率（命中词数 / 总词数）。
func keywordCoverage(text string, tokens []string) float64 {
	if len(tokens) == 0 {
		return 0
	}
	lower := strings.ToLower(text)
	hits := 0
	for _, tok := range tokens {
		if strings.Contains(lower, strings.ToLower(tok)) {
			hits++
		}
	}
	return float64(hits) / float64(len(tokens))
}

// rerankPrecisionItems 对 RRF 前 N 条做重排，写回重排分。
//
// 重排未配置 / 调用失败 / 分数条数不匹配 → 降级并跳过（保留 RRF 排序）。
// 第二个返回值是降级原因（空串表示重排正常）。
func (s *Service) rerankPrecisionItems(ctx context.Context, items []PrecisionItem, q PrecisionQuery) ([]PrecisionItem, string) {
	if s.reranker == nil || len(items) == 0 {
		return items, ""
	}
	limit := precisionRerankTop
	if len(items) < limit {
		limit = len(items)
	}
	heads := items[:limit]

	query := rerankQueryText(Query{
		SoftwareName: q.SoftwareName,
		Version:      q.Version,
		Keyword:      q.Keyword,
	})
	if query == "" {
		return items, ""
	}

	affected, err := s.affectedProductLabels(ctx, heads)
	if err != nil {
		return items, ""
	}

	docs := make([]string, 0, len(heads))
	for i := range heads {
		docs = append(docs, precisionRerankDocument(heads[i], affected[heads[i].PrimaryID]))
	}

	callCtx, cancel := context.WithTimeout(ctx, rerankTimeout)
	defer cancel()

	scores, err := s.reranker.Rerank(callCtx, query, docs)
	if err != nil {
		return items, rerankDegradedReason(err)
	}
	if len(scores) != len(docs) {
		return items, DegradedRerankError
	}
	for i := range heads {
		sc := scores[i]
		heads[i].rerank = &sc
	}
	return items, ""
}

// affectedProductLabels 取候选条目的受影响产品标签（"vendor product version"）。
func (s *Service) affectedProductLabels(ctx context.Context, items []PrecisionItem) (map[string]string, error) {
	out := make(map[string]string, len(items))
	if len(items) == 0 {
		return out, nil
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.PrimaryID)
	}
	// 这里用 primary_id 查不到 affected_products（它挂的是内部 UUID），
	// 因此按漏洞主键查。
	rows, err := s.pool.Query(ctx, `
		SELECT v.primary_id, ap.vendor, ap.product,
		       coalesce(nullif(ap.version_range_raw,''), nullif(ap.version_exact,''),
		                nullif(ap.version_start,''), '')
		  FROM affected_products ap
		  JOIN vulnerabilities v ON v.id = ap.vulnerability_id
		 WHERE v.primary_id = ANY($1::text[])
		 LIMIT $2`, ids, len(ids)*4)
	if err != nil {
		return nil, fmt.Errorf("读取受影响产品失败：%w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			primaryID string
			vendor    string
			product   string
			version   string
		)
		if err := rows.Scan(&primaryID, &vendor, &product, &version); err != nil {
			return nil, fmt.Errorf("读取受影响产品失败：%w", err)
		}
		if _, ok := out[primaryID]; ok {
			continue
		}
		label := strings.TrimSpace(vendor + " " + product)
		if v := strings.TrimSpace(version); v != "" {
			label += " " + v
		}
		out[primaryID] = label
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取受影响产品失败：%w", err)
	}
	return out, nil
}

// precisionRerankDocument 拼装送入重排模型的文档文本。
func precisionRerankDocument(it PrecisionItem, affected string) string {
	parts := make([]string, 0, 3)
	if title := strings.TrimSpace(it.Title); title != "" {
		parts = append(parts, title)
	}
	if desc := strings.TrimSpace(it.Description); desc != "" {
		parts = append(parts, truncateRunes(desc, rerankDocMaxRunes))
	}
	if a := strings.TrimSpace(affected); a != "" {
		parts = append(parts, "受影响产品："+a)
	}
	return strings.Join(parts, "\n")
}

// itemsHaveRerank 判断条目里是否带重排分。
func itemsHaveRerank(items []PrecisionItem) bool {
	for i := range items {
		if items[i].rerank != nil {
			return true
		}
	}
	return false
}

// orderPrecisionItems 按 spec §6.7 的排序键排序（原地）。
func orderPrecisionItems(items []PrecisionItem, useRerank bool, pocIntent bool) {
	sort.SliceStable(items, func(a, b int) bool {
		ia, ib := &items[a], &items[b]
		// 键 1：重排分（未启用时跳过）。
		if useRerank && ia.rerank != nil && ib.rerank != nil && *ia.rerank != *ib.rerank {
			return *ia.rerank > *ib.rerank
		}
		// 键 2：RRF 融合分。
		if ia.rrf != ib.rrf {
			return ia.rrf > ib.rrf
		}
		// 次级信号：关键词覆盖率。
		if ia.coverage != ib.coverage {
			return ia.coverage > ib.coverage
		}
		// 次级信号：PoC（仅在关键词表达可利用意图时生效）。
		if pocIntent && ia.pocRank != ib.pocRank {
			return ia.pocRank > ib.pocRank
		}
		// 键 3：版本命中档位。
		if ia.versionRank != ib.versionRank {
			return ia.versionRank > ib.versionRank
		}
		// 键 4：CVSS（NULL 垫底）。
		if c := cvssCompare(ia.CVSSV3Score, ib.CVSSV3Score); c != 0 {
			return c > 0
		}
		// 键 5：发布时间（NULL 垫底）。
		if !publishedEqual(ia.PublishedAt, ib.PublishedAt) {
			return publishedDesc(ia.PublishedAt, ib.PublishedAt)
		}
		// 键 6：主键升序（稳定兜底）。
		return ia.PrimaryID < ib.PrimaryID
	})
}

// cvssCompare 比较两个 CVSS 分（NULL 视为 -1，垫底）。
func cvssCompare(a, b *float64) int {
	av, bv := -1.0, -1.0
	if a != nil {
		av = *a
	}
	if b != nil {
		bv = *b
	}
	switch {
	case av > bv:
		return 1
	case av < bv:
		return -1
	default:
		return 0
	}
}

// publishedDesc 判断 a 是否比 b 新（NULL 视为最旧）。
func publishedDesc(a, b *time.Time) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	return a.After(*b)
}

// publishedEqual 判断两个发布时间是否相同（NULL 与 NULL 视为相同）。
func publishedEqual(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

// fillPrecisionPoC 给条目补 PoC 信号。
func (s *Service) fillPrecisionPoC(ctx context.Context, items []PrecisionItem) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.PrimaryID)
	}
	infos, err := s.derivePoC(ctx, ids)
	if err != nil {
		return err
	}
	for i := range items {
		// 先给"无信号"底色，避免输出里出现空的 confidence（不在枚举内）。
		items[i].PoC = newEmptyPoC()
		if info, ok := infos[items[i].PrimaryID]; ok {
			items[i].PoC = info
			items[i].pocRank = pocRankOf(info)
		}
		items[i].PoC.Summary = pocSummaryFromDescription(items[i].Description)
	}
	return nil
}

// pocRankOf 把 PoC 置信度映射成排序权重。
func pocRankOf(info PoCInfo) int {
	switch info.Confidence {
	case PoCConfidenceSource:
		return 2
	case PoCConfidenceHeuristic:
		return 1
	default:
		return 0
	}
}

// supplementPrecision 在硬范围为空时给范围外线索（全库语义 + 重排）。
func (s *Service) supplementPrecision(ctx context.Context, q PrecisionQuery) ([]PrecisionItem, error) {
	if s.embedder == nil || s.reranker == nil {
		return nil, nil
	}
	cands, err := s.semanticSearch(ctx, Query{
		SoftwareName: q.SoftwareName,
		Version:      q.Version,
		Keyword:      q.Keyword,
	})
	if err != nil {
		return nil, nil
	}
	ids := make([]string, 0, len(cands))
	sim := make(map[string]float64, len(cands))
	for _, c := range cands {
		if c.similarity < precisionSupplementSimMin {
			continue
		}
		ids = append(ids, c.vulnID)
		sim[c.vulnID] = c.similarity
	}
	if len(ids) == 0 {
		return nil, nil
	}
	fetched, err := s.fetchItemsByID(ctx, ids)
	if err != nil {
		return nil, nil
	}
	docs := make([]string, 0, len(fetched))
	for _, it := range fetched {
		docs = append(docs, rerankDocument(it))
	}
	query := rerankQueryText(Query{
		SoftwareName: q.SoftwareName,
		Version:      q.Version,
		Keyword:      q.Keyword,
	})
	callCtx, cancel := context.WithTimeout(ctx, rerankTimeout)
	defer cancel()
	scores, err := s.reranker.Rerank(callCtx, query, docs)
	if err != nil || len(scores) != len(docs) {
		return nil, nil
	}
	type scored struct {
		item  Item
		score float64
	}
	list := make([]scored, 0, len(fetched))
	for i, it := range fetched {
		if scores[i] < precisionSupplementRerankMin {
			continue
		}
		list = append(list, scored{item: it, score: scores[i]})
	}
	sort.SliceStable(list, func(a, b int) bool {
		return list[a].score > list[b].score
	})
	if len(list) > precisionSupplementMax {
		list = list[:precisionSupplementMax]
	}
	out := make([]PrecisionItem, 0, len(list))
	for _, sc := range list {
		out = append(out, PrecisionItem{
			PrimaryID:    sc.item.PrimaryID,
			Title:        sc.item.Title,
			Severity:     sc.item.Severity,
			CVSSV3Score:  sc.item.CVSSV3Score,
			PublishedAt:  sc.item.PublishedAt,
			Status:       sc.item.Status,
			VersionMatch: string(version.KindUnknown),
			Scope:        PrecisionScopeOutOfScopeSupplement,
			MatchedBy:    []string{precisionChannelSemantic},
			SourceIDs:    []string{},
			Description:  sc.item.Description,
			PoC:          newEmptyPoC(),
		})
	}
	return out, nil
}

// mergeUnique 合并两个字符串切片并去重（保序）。
func mergeUnique(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, v := range list {
			if v == "" {
				continue
			}
			if _, ok := seen[v]; ok {
				continue
			}
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}
