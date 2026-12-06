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
//
// # 性能口径
//
// 真库实测（657431 条漏洞 / 118 万条受影响产品）下，检索要满足 PRD 的
// P95 ≤500ms，必须做到三件事，本包全部按此实现：
//
//  1. trigram 相似度用 pg_trgm 的 % 运算符表达，而不是 similarity() > 阈值。
//     前者能走 GIN 索引（Bitmap Index Scan），后者退化成全表扫描，
//     两者耗时差两个数量级。阈值通过 pg_trgm.similarity_threshold 显式设置，
//     保证与"similarity() > 阈值"语义一致。
//  2. 受影响产品行（几十万行）绝不整批拉回应用层：候选产品 → 命中漏洞集合
//     全部在 SQL 里做完，只把"去重后的版本元组"拉回应用层跑 version.Match，
//     判定结果再按元组键带回 SQL 收窄漏洞集合。
//  3. 漏洞 ID 过滤一律用 uuid 比较（v.id = ANY($1::uuid[])），
//     不用 v.id::text = ANY($1::text[])——后者无法用主键索引，
//     实测 2.3 万个 ID 要 65 秒。
//  4. 关键字过滤用 ILIKE 子串包含，而不是 similarity() > 阈值：
//     后者既误杀（整段文本与关键字的相似度要超过 0.15，实际几乎不成立，
//     真库实测 product='nginx' 的 491 条漏洞加上关键字后只剩 4 条），
//     又走不了索引（真库实测全表扫描 25 秒）。ILIKE 能命中 trigram 索引，
//     真库实测 22ms（见 keywordFilter 的注释）。
package search

import (
	"context"
	"errors"
	"fmt"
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
//
// Deprecated: 空查询现在是合法请求——不填任何条件时返回最近更新的漏洞
// （见 Search 的说明）。该错误保留只为兼容旧调用方。
var ErrEmptyQuery = errors.New("查询条件为空：software_name 与 keyword 至少需要提供一个")

// Query 是一次结构化检索的入参。
type Query struct {
	// SoftwareName 产品名（可命中别名表）。
	SoftwareName string
	// Version 目标版本（可空；为空时不做版本过滤）。
	Version string
	// Keyword 标题/描述关键词（可空）。
	Keyword string
	// ID 漏洞 ID 精准查询（可空）。
	//
	// 支持三种形态：
	//   - 规范编号（primary_id，如 CVE-2024-0001、CNNVD-2024-001）；
	//   - 数据源自己的编号（source_id，如 GHSA-xxxx、GO-2022-0387）；
	//   - 内部 UUID。
	//
	// 大小写不敏感：常见前缀（CVE-/CNNVD-/CNVD-）会被归一，
	// 其余编号同时按原样与全大写两种形态匹配。
	ID string
	// Source 数据来源（可空）。
	//
	// 匹配 vulnerability_sources.source（nvd / cvelistv5 / osv / avd 等），
	// 大小写不敏感；同时兼容直接填来源编号（source_id）。
	Source string
	// Sort 排序方式：published_desc（默认）/ cvss / published_asc / type。
	Sort string
	// Page 页码，从 1 开始；<=0 视为 1。
	Page int
	// PageSize 每页条数；<=0 视为 20，>100 截断为 100。
	PageSize int
	// IncludeWithdrawn 为真时同时返回 withdrawn / rejected 记录。
	IncludeWithdrawn bool
	// EnableSemantic 为真时在结构化结果之上叠加语义召回（M2-03）。
	//
	// 未配置向量服务、服务不可用或回填未完成时不会失败，
	// 而是回退纯工程结果并在 Result 上标记 degraded / degraded_reason（M2-04）。
	EnableSemantic bool
	// EnableRerank 为真时对当页候选做重排（M3-01）。
	//
	// 未配置重排服务、超时或出错时不会失败，而是保留原排序
	// 并在 Result 上标记 degraded / degraded_reason。
	EnableRerank bool
}

// SourceRef 是一条漏洞在某来源下的记录标识。
//
// 用途：检索结果要能"钻取"到各来源的详情页，就得知道每个源内编号
// 属于哪个来源（同一个 CVE-xxxx 在 nvd 与 cvelistv5 下是两个不同的源内编号，
// 但对应的详情页不一样）。SourceIDs 只是编号列表，SourceRef 带上来源名。
type SourceRef struct {
	// Source 是来源标识（cvelistv5 / nvd / osv / cnnvd / cnvd / avd）。
	Source string `json:"source"`
	// SourceID 是源内编号（CVE 编号 / AVD 编号 / GHSA 等）。
	SourceID string `json:"source_id"`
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
	// Sources 是各来源的编号明细（带来源名），供前端钻取到来源详情页。
	Sources []SourceRef `json:"sources,omitempty"`
	// RefURLs 是该漏洞的参考链接集合（各来源给出的详情页地址）。
	RefURLs []string `json:"ref_urls,omitempty"`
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
	// embedder 为 nil 表示未配置语义检索（纯工程模式，M1 口径）。
	embedder Embedder
	// reranker 为 nil 表示未配置重排服务（重排降级为 rerank_not_configured）。
	reranker Reranker
}

// New 构造纯工程检索服务（无语义检索）。
func New(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool}
}

// NewWithEmbedder 构造带语义检索的检索服务（M2）。
//
// embedder 为 nil 时等价于 New(pool)：语义检索一律降级为 embedding_not_configured。
func NewWithEmbedder(pool *pgxpool.Pool, embedder Embedder) *Service {
	return &Service{pool: pool, embedder: embedder}
}

// NewWithEnhancers 构造带语义检索与重排的检索服务（M2 + M3）。
//
// embedder 为 nil 时语义检索一律降级为 embedding_not_configured；
// reranker 为 nil 时重排一律降级为 rerank_not_configured。
func NewWithEnhancers(pool *pgxpool.Pool, embedder Embedder, reranker Reranker) *Service {
	return &Service{pool: pool, embedder: embedder, reranker: reranker}
}

// Search 执行一次结构化检索。
func (s *Service) Search(ctx context.Context, q Query) (Result, error) {
	if s == nil || s.pool == nil {
		return Result{}, errors.New("检索服务未初始化")
	}

	softwareName := strings.TrimSpace(q.SoftwareName)
	keyword := strings.TrimSpace(q.Keyword)
	// 空查询是合法请求：不填任何条件时返回最近更新的漏洞，
	// 让检索页在用户还没输入时也有内容可看（排序默认 published_desc）。

	page, pageSize := normalizePaging(q.Page, q.PageSize)
	sort := normalizeSort(q.Sort)

	// 1) 候选产品 → 候选版本元组 → 版本判定（必须走 version.Match）；
	// 2) 判定结果按版本元组键带回 SQL，筛出漏洞集合并排序分页。
	scope, err := s.resolveProductScope(ctx, softwareName, strings.TrimSpace(q.Version))
	if err != nil {
		return Result{}, err
	}

	// 宽列（标题/描述/等级）是否在主查询里取：
	//   - 有关键字过滤时必须取（过滤条件就在宽列上）；
	//   - 有产品维度时也直接取（命中集合已被产品维度收窄，取宽列代价可接受）。
	// 其余情况（无产品维度 + 无关键字）先只取排序需要的窄列，
	// 再按主键回表补齐宽列——避免为 20 条结果回表几十万行漏洞记录。
	withWide := keyword != "" || scope.filter

	plan, err := s.buildSearchQuery(scope, q, sort, page, pageSize, withWide)
	if err != nil {
		return Result{}, err
	}

	// 总数统计与当页查询互不依赖，并行发起。
	//
	// 无产品维度时命中集合可能覆盖整表（真库 68 万行），
	// count(*) OVER () 会把整表物化出来，所以总数单独查一次；
	// 两次查询都得扫表，串行执行耗时相加，并行后接近单次扫描的耗时。
	totalCh := make(chan countResult, 1)
	if plan.countSQL != "" {
		go func() {
			totalCh <- s.countHits(ctx, plan)
		}()
	}

	rows, err := s.pool.Query(ctx, plan.listSQL, plan.listArgs...)
	if err != nil {
		return Result{}, fmt.Errorf("执行检索失败：%w", err)
	}
	defer rows.Close()

	// narrowRow 是主查询返回的一行：窄列 + 可选宽列。
	type narrowRow struct {
		id        string
		primaryID string
		score     *float64
		published *time.Time
		status    string
		rank      int
		title     string
		severity  string
		desc      string
	}

	results := make([]narrowRow, 0, pageSize)
	var total int64
	for rows.Next() {
		var (
			r        narrowRow
			title    *string
			desc     *string
			severity *string
			rank     *int
		)
		// title / description 在库里可空（ETL 侧把空字符串写成 NULL），
		// 扫进 *string 再归一，否则遇到 NULL 会直接报
		// "cannot scan NULL into *string"，整次检索 500。
		if err := rows.Scan(&r.id, &r.primaryID, &r.score, &r.published, &r.status,
			&title, &severity, &desc, &rank, &total); err != nil {
			return Result{}, fmt.Errorf("读取检索结果失败：%w", err)
		}
		if rank != nil {
			r.rank = *rank
		}
		if title != nil {
			r.title = *title
		}
		if severity != nil {
			r.severity = *severity
		}
		if desc != nil {
			r.desc = *desc
		}
		results = append(results, r)
	}
	if err := rows.Err(); err != nil {
		return Result{}, fmt.Errorf("读取检索结果失败：%w", err)
	}

	// 收总数：单独统计时以统计查询为准（列表查询里的 total 列是占位 0）。
	if plan.countSQL != "" {
		c := <-totalCh
		if c.err != nil {
			return Result{}, c.err
		}
		total = c.total
	}

	// 宽列回表：主查询没取宽列时，按主键把这一页的几十行补齐。
	if !withWide && len(results) > 0 {
		ids := make([]string, 0, len(results))
		for _, r := range results {
			ids = append(ids, r.id)
		}
		wideRows, err := s.pool.Query(ctx,
			`SELECT id::text, title, severity, description
			   FROM vulnerabilities WHERE id = ANY($1::text[]::uuid[])`, ids)
		if err != nil {
			return Result{}, fmt.Errorf("读取漏洞详情失败：%w", err)
		}
		defer wideRows.Close()
		wide := make(map[string]narrowRow, len(results))
		for wideRows.Next() {
			var (
				id       string
				title    *string
				severity *string
				desc     *string
			)
			if err := wideRows.Scan(&id, &title, &severity, &desc); err != nil {
				return Result{}, fmt.Errorf("读取漏洞详情失败：%w", err)
			}
			w := narrowRow{id: id}
			if title != nil {
				w.title = *title
			}
			if severity != nil {
				w.severity = *severity
			}
			if desc != nil {
				w.desc = *desc
			}
			wide[id] = w
		}
		if err := wideRows.Err(); err != nil {
			return Result{}, fmt.Errorf("读取漏洞详情失败：%w", err)
		}
		for i := range results {
			if w, ok := wide[results[i].id]; ok {
				results[i].title = w.title
				results[i].severity = w.severity
				results[i].desc = w.desc
			}
		}
	}

	items := make([]Item, 0, pageSize)
	vulnIDs := make([]string, 0, pageSize)
	for _, r := range results {
		vulnIDs = append(vulnIDs, r.id)
	}

	// 版本命中类型：窄列形态没带 rk，这里按当页漏洞回查一次。
	ranks := map[string]int{}
	if plan.needRank {
		ranks, err = s.fetchVersionRanks(ctx, scope, vulnIDs)
		if err != nil {
			return Result{}, err
		}
	}

	for _, r := range results {
		rank := r.rank
		if plan.needRank {
			if v, ok := ranks[r.id]; ok {
				rank = v
			} else {
				rank = 0
			}
		}
		items = append(items, Item{
			PrimaryID:    r.primaryID,
			Title:        r.title,
			Severity:     r.severity,
			CVSSV3Score:  r.score,
			PublishedAt:  r.published,
			Status:       r.status,
			SourceIDs:    []string{},
			VersionMatch: rankToKind(rank),
			Description:  r.desc,
		})
	}

	// 聚合来源 ID：一条漏洞可能有多个来源记录。
	//
	// 一次查询同时取三样东西：来源名、源内编号、参考链接。
	//   - 来源名 + 源内编号：前端据此钻取到各来源的详情页（同一个 CVE 在不同
	//     来源下的详情页不同，只有编号是不够的）；
	//   - 参考链接（vulnerabilities.ref_urls）：AVD 等来源给出的详情页地址，
	//     是"从 CVE 钻到 AVD 详情"的直接入口。
	if len(vulnIDs) > 0 {
		srcRows, err := s.pool.Query(ctx,
			`SELECT vs.vulnerability_id::text, vs.source, vs.source_id,
			        coalesce(v.ref_urls, '{}'::text[])
			   FROM vulnerability_sources vs
			   JOIN vulnerabilities v ON v.id = vs.vulnerability_id
			  WHERE vs.vulnerability_id = ANY($1::text[]::uuid[])
			  ORDER BY vs.source, vs.source_id`, vulnIDs)
		if err != nil {
			return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		defer srcRows.Close()
		byID := make(map[string][]SourceRef, len(vulnIDs))
		urlsByID := make(map[string][]string, len(vulnIDs))
		for srcRows.Next() {
			var (
				vid     string
				ref     SourceRef
				refURLs []string
			)
			if err := srcRows.Scan(&vid, &ref.Source, &ref.SourceID, &refURLs); err != nil {
				return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
			}
			byID[vid] = append(byID[vid], ref)
			if len(refURLs) > 0 && len(urlsByID[vid]) == 0 {
				urlsByID[vid] = refURLs
			}
		}
		if err := srcRows.Err(); err != nil {
			return Result{}, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		for i := range items {
			refs, ok := byID[vulnIDs[i]]
			if !ok || len(refs) == 0 {
				continue
			}
			items[i].Sources = refs
			ids := make([]string, 0, len(refs))
			for _, ref := range refs {
				ids = append(ids, ref.SourceID)
			}
			items[i].SourceIDs = ids
			if urls := urlsByID[vulnIDs[i]]; len(urls) > 0 {
				items[i].RefURLs = urls
			}
		}
	}

	res := Result{
		Items:             items,
		Total:             total,
		Page:              page,
		PageSize:          pageSize,
		EnhancementStatus: EnhancementNone,
		Degraded:          false,
		DegradedReason:    "",
	}

	// 语义增强（M2-03 / M2-04）：只在调用方显式开启时生效；
	// 任何失败都只降级、不报错——纯工程结果永远可用。
	if q.EnableSemantic {
		s.applySemanticEnhancement(ctx, q, &res)
	}

	// 重排（M3-01）：只在调用方显式开启时生效；
	// 失败只降级、不报错——纯工程结果永远可用。
	if q.EnableRerank {
		s.applyRerank(ctx, q, &res)
	}
	return res, nil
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

	// 内部 UUID 走 uuid 比较（能用主键索引）；否则只能按 primary_id 查。
	// 不要写 v.id::text = $1——那样会退化成全表扫描。
	byUUID := isUUID(id)
	sql := `SELECT v.id::text, v.primary_id, v.title, v.severity, v.cvss_v3_score,
			v.published_at, v.status, v.description
		 FROM vulnerabilities v
		 WHERE v.primary_id = $1`
	args := []any{id}
	if byUUID {
		sql += ` OR v.id = $2::uuid`
		args = append(args, id)
	}

	var (
		it        Item
		title     *string
		desc      *string
		severity  *string
		score     *float64
		published *time.Time
		vulnID    string
	)
	err := s.pool.QueryRow(ctx, sql, args...).
		Scan(&vulnID, &it.PrimaryID, &title, &severity, &score, &published,
			&it.Status, &desc)
	if errors.Is(err, pgx.ErrNoRows) {
		return Item{}, false, nil
	}
	if err != nil {
		return Item{}, false, fmt.Errorf("查询漏洞失败：%w", err)
	}
	if title != nil {
		it.Title = *title
	}
	if desc != nil {
		it.Description = *desc
	}
	if severity != nil {
		it.Severity = *severity
	}
	it.CVSSV3Score = score
	it.PublishedAt = published
	it.SourceIDs = []string{}

	// 来源明细：来源名 + 源内编号 + 参考链接（钻取到各来源详情页用）。
	//
	// 注意用的是 vulnID（上面查到的行主键）而不是入参 id：
	// 入参可能是 primary_id（如 CVE-2024-0001），拿它去比 vulnerability_id
	// 会一条都匹配不上，来源列表就是空的。
	srcSQL := `SELECT vs.source, vs.source_id, coalesce(v.ref_urls, '{}'::text[])
			   FROM vulnerability_sources vs
			   JOIN vulnerabilities v ON v.id = vs.vulnerability_id
			  WHERE vs.vulnerability_id = $1::uuid
			  ORDER BY vs.source, vs.source_id`
	if byUUID {
		srcSQL = `SELECT vs.source, vs.source_id, coalesce(v.ref_urls, '{}'::text[])
			   FROM vulnerability_sources vs
			   JOIN vulnerabilities v ON v.id = vs.vulnerability_id
			  WHERE vs.vulnerability_id = $1::uuid
			  ORDER BY vs.source, vs.source_id`
	}
	rows, err := s.pool.Query(ctx, srcSQL, vulnID)
	if err != nil {
		return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			ref     SourceRef
			refURLs []string
		)
		if err := rows.Scan(&ref.Source, &ref.SourceID, &refURLs); err != nil {
			return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
		}
		it.Sources = append(it.Sources, ref)
		it.SourceIDs = append(it.SourceIDs, ref.SourceID)
		if len(refURLs) > 0 && len(it.RefURLs) == 0 {
			it.RefURLs = refURLs
		}
	}
	if err := rows.Err(); err != nil {
		return Item{}, false, fmt.Errorf("读取漏洞来源失败：%w", err)
	}
	return it, true, nil
}

// productTupleExpr 是"版本元组"的规范文本表达。
//
// 受影响产品的一行里，真正影响版本判定的只有版本相关字段，而它们有两种形态：
//
//  1. **精确版本行**：version_exact 归一后非空。version.Match 对这类行只比较
//     精确版本（相等即 exact，不等即 none），区间字段不参与判定。
//  2. **区间版本行**：version_exact 归一后为空。此时 version.Match 走
//     range_kind + version_start / version_end / last_affected 的区间判定。
//
// 把这两种形态分开处理有两个好处：
//   - 判定对象从"十几万行受影响产品"缩小到"去重后的版本元组"，
//     version.Match 只需要在去重后的元组上跑一遍；
//   - 判定结果（命中的元组键）能原样带回 SQL，由 SQL 完成漏洞集合筛选，
//     不必把几十万行受影响产品拉回应用层。
//
// 关键：version.Match 仍是唯一的版本判定实现，SQL 只做"命中集合"的集合运算，
// 不在 SQL 里另写一套版本比较逻辑。
const (
	// productTupleExpr 用 chr(31)（单元分隔符）拼出版本元组键。
	// 键完全由 SQL 生成并原样回传，Go 侧不重新计算，避免两边口径漂移。
	productTupleExpr = `concat_ws(chr(31), coalesce(ap.range_kind, ''), ` +
		`coalesce(ap.version_start, ''), ap.version_start_exclusive::text, ` +
		`coalesce(ap.version_end, ''), ap.version_end_inclusive::text, ` +
		`coalesce(ap.version_exact, ''), coalesce(ap.last_affected, ''))`
)

// versionTuple 是一条去重后的版本元组。
type versionTuple struct {
	// key 与 SQL 侧 productTupleExpr 生成的键一一对应。
	key string
	// 以下字段用于 version.Match。
	rangeKind      string
	versionStart   string
	startExclusive bool
	versionEnd     string
	endInclusive   bool
	versionExact   string
	lastAffected   string
}

// productScope 是按产品名圈定出来的检索范围。
type productScope struct {
	// filter 为真表示要按候选产品过滤漏洞集合；
	// 为假表示只按关键字检索（不涉及产品维度）。
	filter bool
	// vendors / products 是候选的 (vendor, product) 配对，两个数组下标一一对应。
	vendors  []string
	products []string
	// keepAll 为真表示不按版本过滤（查询版本为空或不可解析）。
	keepAll bool
	// keepKeys / keepRanks 是"通过版本判定"的版本元组键及其命中类型权重，
	// 两个数组下标一一对应。
	keepKeys  []string
	keepRanks []int
}

// versionKindRank 把版本命中类型映射成可比较的权重。
//
// 权重顺序与旧口径一致：exact > range > unknown。
// 同一漏洞可能有多条受影响产品，取权重最高的那条作为该漏洞的命中类型。
func versionKindRank(kind version.Kind) int {
	switch kind {
	case version.KindExact:
		return 3
	case version.KindRange:
		return 2
	case version.KindUnknown:
		return 1
	default:
		return 0
	}
}

// rankToKind 把权重还原成版本命中类型。
func rankToKind(rank int) string {
	switch {
	case rank >= 3:
		return string(version.KindExact)
	case rank == 2:
		return string(version.KindRange)
	default:
		return string(version.KindUnknown)
	}
}

// resolveProductScope 按产品名查出候选产品、候选版本元组与版本判定结果。
//
// 三步走：
//  1. 候选产品：别名表命中（精确 + trigram）；别名表没命中时退回受影响产品名；
//  2. 候选版本元组：这批候选产品下所有受影响产品的版本字段去重；
//  3. 版本判定：对每个去重后的元组跑 version.Match，得到命中的元组集合。
//
// 注意：版本判定仍然只走 version.Match（不另写一套字符串比较），
// 但判定对象从"几十万行受影响产品"缩小到"去重后的版本元组"，
// 结果再按同一个元组键带回 SQL 完成漏洞集合筛选。
func (s *Service) resolveProductScope(ctx context.Context, softwareName, queryVersion string) (*productScope, error) {
	scope := &productScope{}
	if softwareName == "" {
		return scope, nil
	}

	// 别名归一口径与 product_aliases.alias_norm 一致（lower + 去空白与分隔符）；
	// 产品名归一口径与 affected_products.product 一致（lower + 去空白）。
	aliasKey := domain.NormalizeAlias(softwareName)
	productKey := domain.NormalizeProduct(softwareName)

	vendors, products, err := s.candidateProducts(ctx, aliasKey, productKey)
	if err != nil {
		return nil, err
	}
	return s.scopeFromCandidates(ctx, vendors, products, queryVersion)
}

// scopeFromCandidates 对候选产品做版本判定，产出漏洞集合范围。
//
// 它与候选产品的查法解耦，好让高精度管线（precision.go）在三级产品解析
// 之后复用同一套版本判定口径。
func (s *Service) scopeFromCandidates(ctx context.Context, vendors, products []string, queryVersion string) (*productScope, error) {
	scope := &productScope{}
	scope.filter = true
	scope.vendors = vendors
	scope.products = products
	if len(vendors) == 0 {
		return scope, nil
	}

	// 查询版本为空或不可解析时，version.Match 对任何受影响产品都返回
	// KindUnknown（宁不过滤不误过滤），因此完全不需要做版本判定，
	// 也就省掉了"去重版本元组"这一步最贵的查询。
	if queryVersion == "" || !version.Parseable(queryVersion) {
		scope.keepAll = true
		return scope, nil
	}

	tuples, err := s.candidateVersionTuples(ctx, vendors, products)
	if err != nil {
		return nil, err
	}
	for _, t := range tuples {
		p := domain.AffectedProduct{
			RangeKind:             t.rangeKind,
			VersionStart:          t.versionStart,
			VersionStartExclusive: t.startExclusive,
			VersionEnd:            t.versionEnd,
			VersionEndInclusive:   t.endInclusive,
			VersionExact:          t.versionExact,
			LastAffected:          t.lastAffected,
		}
		kind, _ := version.Match(queryVersion, p)
		if kind == version.KindNone {
			// 明确不匹配 → 排除该元组（对应漏洞不会被这一行命中）。
			continue
		}
		scope.keepKeys = append(scope.keepKeys, t.key)
		scope.keepRanks = append(scope.keepRanks, versionKindRank(kind))
	}
	return scope, nil
}

// candidateProducts 查候选的 (vendor, product) 配对。
//
// 别名表优先：精确命中或 trigram 相似命中（阈值 aliasSimilarityThreshold）。
// 别名表一条都没命中时，才退回受影响产品名（精确 + trigram）。
//
// trigram 相似度用 pg_trgm 的 % 运算符表达，而不是 similarity() > 阈值：
// 前者能走 idx_alias_trgm / idx_affected_product_trgm 的 GIN 索引，
// 后者会退化成全表扫描（真库实测：similarity() > 0.3 走 Seq Scan，
// % 走 Bitmap Index Scan，耗时差两个数量级）。
// % 的阈值取自 pg_trgm.similarity_threshold，会话内显式设成 aliasSimilarityThreshold，
// 保证与"similarity() > aliasSimilarityThreshold"语义一致。
func (s *Service) candidateProducts(ctx context.Context, aliasKey, productKey string) ([]string, []string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, fmt.Sprintf(
		"SET LOCAL pg_trgm.similarity_threshold = %v", aliasSimilarityThreshold)); err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}

	rows, err := tx.Query(ctx,
		`SELECT DISTINCT vendor, product FROM product_aliases
		  WHERE alias_norm = $1 OR alias_norm = $2 OR alias_norm % $1`,
		aliasKey, productKey)
	if err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	vendors, products, err := scanProductPairs(rows)
	if err != nil {
		return nil, nil, err
	}
	if len(vendors) > 0 {
		if err := tx.Commit(ctx); err != nil {
			return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
		}
		return vendors, products, nil
	}

	// 别名表没命中 → 退回受影响产品名。精确与 trigram 分成两条分支，
	// 让 planner 分别用上 idx_affected_product 与 idx_affected_product_trgm
	//（写在同一条 OR 里时 planner 会放弃 GIN 索引退化成全表扫描）。
	rows, err = tx.Query(ctx,
		`SELECT DISTINCT vendor, product FROM affected_products WHERE product = $1
		 UNION
		 SELECT DISTINCT vendor, product FROM affected_products WHERE product % $1`,
		productKey)
	if err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	vendors, products, err = scanProductPairs(rows)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, fmt.Errorf("查询产品候选失败：%w", err)
	}
	return vendors, products, nil
}

// scanProductPairs 读取 (vendor, product) 配对。
func scanProductPairs(rows pgx.Rows) ([]string, []string, error) {
	defer rows.Close()
	var vendors, products []string
	for rows.Next() {
		var vendor, product string
		if err := rows.Scan(&vendor, &product); err != nil {
			return nil, nil, fmt.Errorf("读取产品候选失败：%w", err)
		}
		vendors = append(vendors, vendor)
		products = append(products, product)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("读取产品候选失败：%w", err)
	}
	return vendors, products, nil
}

// candidateVersionTuples 取候选产品下所有受影响产品的去重版本元组。
//
// work_mem 临时调大：DISTINCT 要对几十万行做去重排序，默认 4MB 会落盘。
func (s *Service) candidateVersionTuples(ctx context.Context, vendors, products []string) ([]versionTuple, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("查询版本候选失败：%w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL work_mem = '64MB'"); err != nil {
		return nil, fmt.Errorf("查询版本候选失败：%w", err)
	}

	sql := `SELECT DISTINCT ` + productTupleExpr + ` AS tuple_key,
		       ap.range_kind, ap.version_start, ap.version_start_exclusive,
		       ap.version_end, ap.version_end_inclusive, ap.version_exact, ap.last_affected
		  FROM affected_products ap
		  JOIN unnest($1::text[], $2::text[]) AS c(vendor, product)
		    ON ap.product = c.product AND ap.vendor = c.vendor`

	rows, err := tx.Query(ctx, sql, vendors, products)
	if err != nil {
		return nil, fmt.Errorf("查询版本候选失败：%w", err)
	}
	defer rows.Close()

	var tuples []versionTuple
	for rows.Next() {
		var (
			t         versionTuple
			start     *string
			end       *string
			exact     *string
			last      *string
			startExcl bool
			endIncl   bool
		)
		if err := rows.Scan(&t.key, &t.rangeKind, &start, &startExcl, &end, &endIncl,
			&exact, &last); err != nil {
			return nil, fmt.Errorf("读取版本候选失败：%w", err)
		}
		if start != nil {
			t.versionStart = *start
		}
		if end != nil {
			t.versionEnd = *end
		}
		if exact != nil {
			t.versionExact = *exact
		}
		if last != nil {
			t.lastAffected = *last
		}
		t.startExclusive = startExcl
		t.endInclusive = endIncl
		tuples = append(tuples, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取版本候选失败：%w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("查询版本候选失败：%w", err)
	}
	return tuples, nil
}

// buildSearchQuery 组装最终检索 SQL 与参数。
//
// 产品维度走 CTE：cand（候选产品）→ hits（命中漏洞集合）。
// 版本过滤通过 keepKeys（命中的版本元组键）在 hits 里收窄，键由 SQL 生成、
// 原样回传，避免两边口径漂移。
//
// 关键：命中集合通过 `v.id = ANY(ARRAY(SELECT vid FROM hits))` 过滤，
// 而不是 JOIN。实测（65 万条漏洞 / 118 万条受影响产品）：
//
//	JOIN 形式 → planner 选 Hash Join + Seq Scan on vulnerabilities（~500ms）
//	ANY 形式 → planner 选 Index Scan（Index Cond: id = ANY），配合
//	            vulnerabilities(id) INCLUDE(排序键) 的覆盖索引时
//	            能走 Index Only Scan，23 万命中集取 20 条只要 ~113ms。
//
// 关键字维度走标题+描述的 trigram 匹配。
//
// 返回的 needRank 表示：命中集合是按版本过滤得到的（rk 有意义），
// 但窄列形态拿不到 rk，需要另外查一次（见 fetchVersionRanks）。
// searchPlan 是一次检索的 SQL 计划。
type searchPlan struct {
	// listSQL 取当页数据的 SQL。
	listSQL string
	// listArgs 是 listSQL 的参数。
	listArgs []any
	// countSQL 统计命中总数的 SQL；为空表示总数由列表查询的
	// count(*) OVER () 列给出。
	//
	// 产品维度（scope.filter）下命中集合已被收窄，窗口函数代价可接受；
	// 无产品维度时命中集合可能覆盖整表（真库 68 万行），
	// 窗口函数会把整表物化出来，必须单独查一次。
	countSQL string
	// countArgs 是 countSQL 的参数。
	countArgs []any
	// needRank 表示命中集合是按版本过滤得到的，需要另外查一次命中类型。
	needRank bool
}

// buildSearchQuery 组装最终检索 SQL 与参数。
//
// 产品维度走 CTE：cand（候选产品）→ hits（命中漏洞集合）。
// 版本过滤通过 keepKeys（命中的版本元组键）在 hits 里收窄，键由 SQL 生成、
// 原样回传，避免两边口径漂移。
//
// 关键：命中集合通过 `v.id = ANY(ARRAY(SELECT vid FROM hits))` 过滤，
// 而不是 JOIN。实测（65 万条漏洞 / 118 万条受影响产品）：
//
//	JOIN 形式 → planner 选 Hash Join + Seq Scan on vulnerabilities（~500ms）
//	ANY 形式 → planner 选 Index Scan（Index Cond: id = ANY），配合
//	            vulnerabilities(id) INCLUDE(排序键) 的覆盖索引时
//	            能走 Index Only Scan，23 万命中集取 20 条只要 ~113ms。
//
// 关键字维度走标题+描述的 trigram 匹配。
//
// 漏洞 ID 精准查询走 targets CTE（UNION 形态），来源过滤走半连接，
// 两者都拼在同一个 where 里。
//
// 返回的 needRank 表示：命中集合是按版本过滤得到的（rk 有意义），
// 但窄列形态拿不到 rk，需要另外查一次（见 fetchVersionRanks）。
func (s *Service) buildSearchQuery(scope *productScope, q Query, sort string, page, pageSize int, withWide bool) (searchPlan, error) {
	args := make([]any, 0, 10)

	var hitsCTE string
	if scope.filter {
		args = append(args, scope.vendors, scope.products)
		vendorArg, productArg := len(args)-1, len(args)
		if scope.keepAll {
			// 不按版本过滤：直接取候选产品命中的漏洞集合。
			hitsCTE = fmt.Sprintf(`hits AS (
	SELECT ap.vulnerability_id AS vid, 1 AS rk
	  FROM affected_products ap
	  JOIN unnest($%d::text[], $%d::text[]) AS c(vendor, product)
	    ON ap.vendor = c.vendor AND ap.product = c.product
	 GROUP BY ap.vulnerability_id)`, vendorArg, productArg)
		} else {
			args = append(args, scope.keepKeys, scope.keepRanks)
			keyArg, rankArg := len(args)-1, len(args)
			hitsCTE = fmt.Sprintf(`hits AS (
	SELECT ap.vulnerability_id AS vid, max(k.rk) AS rk
	  FROM affected_products ap
	  JOIN unnest($%d::text[], $%d::text[]) AS c(vendor, product)
	    ON ap.vendor = c.vendor AND ap.product = c.product
	  JOIN unnest($%d::text[], $%d::int[]) AS k(key, rk)
	    ON k.key = `+productTupleExpr+`
	 GROUP BY ap.vulnerability_id)`, vendorArg, productArg, keyArg, rankArg)
		}
	}

	// 漏洞 ID 精准查询：targets CTE 用 UNION，而不是 WHERE 里的 OR。
	//
	// OR 形式（v.primary_id = ... OR v.id IN (SELECT ...)）会让 planner
	// 选 Seq Scan on vulnerabilities（真库 68 万行 540ms）；
	// UNION 形式两次索引扫描即可（实测 14ms）。
	var targetsCTE string
	if id := strings.TrimSpace(q.ID); id != "" {
		args = append(args, idMatchCandidates(id))
		idArg := len(args)
		if isUUID(id) {
			args = append(args, id)
			uuidArg := len(args)
			targetsCTE = fmt.Sprintf(`targets AS (
	SELECT id FROM vulnerabilities WHERE primary_id = ANY($%d::text[])
	UNION
	SELECT id FROM vulnerabilities WHERE id = $%d::uuid
	UNION
	SELECT vulnerability_id AS id FROM vulnerability_sources WHERE source_id = ANY($%d::text[]))`, idArg, uuidArg, idArg)
		} else {
			targetsCTE = fmt.Sprintf(`targets AS (
	SELECT id FROM vulnerabilities WHERE primary_id = ANY($%d::text[])
	UNION
	SELECT vulnerability_id AS id FROM vulnerability_sources WHERE source_id = ANY($%d::text[]))`, idArg, idArg)
		}
	}

	// 状态过滤：默认排除 withdrawn / rejected。
	where := "TRUE"
	if !q.IncludeWithdrawn {
		where += " AND v.status = 'active'"
	}

	// 关键字过滤：标题或描述里包含关键字（子串包含、大小写不敏感）。
	keyword := strings.TrimSpace(q.Keyword)
	if keyword != "" {
		var clause string
		args, clause = appendKeywordFilter(args, keyword)
		where += clause
	}

	// 来源过滤：按数据来源（nvd / cvelistv5 / osv / avd 等）或来源编号过滤。
	if source := strings.TrimSpace(q.Source); source != "" {
		var clause string
		args, clause = appendSourceFilter(args, source)
		where += clause
	}

	// 过滤条件参数（count 查询只用到这些）。
	filterArgs := append([]any{}, args...)

	args = append(args, pageSize)
	limitArg := len(args)
	args = append(args, (page-1)*pageSize)
	offsetArg := len(args)

	// 窄列 / 宽列的列清单。
	cols := `v.id::text, v.primary_id, v.cvss_v3_score, v.published_at, v.status`
	if withWide {
		cols += `, v.title, v.severity, v.description`
	} else {
		cols += `, NULL::text, NULL::text, NULL::text`
	}

	// WITH 子句：hits / targets 按需拼接。
	ctes := make([]string, 0, 2)
	if hitsCTE != "" {
		ctes = append(ctes, hitsCTE)
	}
	if targetsCTE != "" {
		ctes = append(ctes, targetsCTE)
	}
	withClause := ""
	if len(ctes) > 0 {
		withClause = "WITH " + strings.Join(ctes, ",\n") + "\n"
	}
	// targets 的挂接方式：targets 很小，直接 JOIN 更快；
	// 窄列形态（走 ANY 过滤命中集合）用 IN 半连接。
	targetsJoin := ""
	targetsWhere := ""
	if targetsCTE != "" {
		targetsJoin = "  JOIN targets t ON t.id = v.id\n"
		targetsWhere = "\n    AND v.id IN (SELECT id FROM targets)"
	}

	// fastByPublished 表示"可以直接按发布时间倒序走有序索引"的形态。
	//
	// 条件：
	//   - 没有产品维度与关键字过滤（命中集合不是算出来的，只能靠索引顺序取当页）；
	//   - 没有 ID 过滤（ID 查询走 targets CTE，命中集合很小，不走这条路）；
	//   - 排序是发布时间倒序（与 idx_vuln_sort_published 的顺序一致）；
	//   - 来源过滤要么没有，要么是"来源名"形态（能走索引探针）。
	//
	// 只有这种形态能安全地加 `published_at IS NOT NULL`：其它形态的命中集合
	// 本来就可能包含发布时间为空的记录，加了这个条件会漏数据。
	// 没有发布时间的记录本来就无法参与"按时间排序"，因此总数统计用同一个条件，
	// 保证列表条数与总数口径一致。
	sourceRaw := strings.TrimSpace(q.Source)
	fastByPublished := !scope.filter &&
		keyword == "" &&
		strings.TrimSpace(q.ID) == "" &&
		sort == SortPublishedDes &&
		(sourceRaw == "" || sourceFilterIndexable(sourceRaw))
	if fastByPublished {
		where += " AND v.published_at IS NOT NULL"
	}

	plan := searchPlan{}
	switch {
	case scope.filter && withWide:
		// 有关键字过滤时宽列必须一起取（过滤条件就在宽列上），
		// 这时 JOIN 与 ANY 的差别不大，保持 JOIN 形态。
		plan.listSQL = withClause + `SELECT ` + cols + `, h.rk, count(*) OVER () AS total
  FROM hits h
  JOIN vulnerabilities v ON v.id = h.vid
` + targetsJoin + ` WHERE ` + where + targetsWhere + `
 ORDER BY ` + orderByClause(sort) + fmt.Sprintf(`
 LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
	case scope.filter:
		// 窄列形态：用 ANY 过滤命中集合，让 planner 走索引。
		plan.listSQL = withClause + `SELECT ` + cols + `, NULL::int AS rk, count(*) OVER () AS total
  FROM vulnerabilities v
 WHERE v.id = ANY(ARRAY(SELECT vid FROM hits))` + targetsWhere + `
    AND ` + where + `
 ORDER BY ` + orderByClause(sort) + fmt.Sprintf(`
 LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
	default:
		// 无产品维度：命中集合可能覆盖整表，count(*) OVER () 会把整表物化，
		// 因此总数单独查一次（countSQL），与列表查询并行发起。
		if fastByPublished {
			// 索引快路径：ORDER BY published_at DESC 与 idx_vuln_sort_published 一致，
			// 命中集合靠 EXISTS 索引探针逐行过滤（来源过滤形态），
			// 直接取当页：真库 68 万行，空条件约 2ms、按来源约 36ms。
			plan.listSQL = withClause + `SELECT ` + cols + `, 1 AS rk, 0::bigint AS total
  FROM vulnerabilities v
 WHERE ` + where + `
  ORDER BY v.published_at DESC, v.cvss_v3_score DESC NULLS LAST, v.primary_id ASC` + fmt.Sprintf(`
  LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
		} else {
			plan.listSQL = withClause + `SELECT ` + cols + `, 1 AS rk, 0::bigint AS total
  FROM vulnerabilities v
` + targetsJoin + ` WHERE ` + where + `
  ORDER BY ` + orderByClause(sort) + fmt.Sprintf(`
  LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
		}
		plan.countSQL = withClause + `SELECT count(*)
  FROM vulnerabilities v
` + targetsJoin + ` WHERE ` + where
	}
	plan.listArgs = args
	plan.countArgs = filterArgs
	// 只有走版本过滤的命中集合才需要额外查 rk。
	// 宽列形态的 hits CTE 里已经带出 h.rk，不用再查一次。
	plan.needRank = scope.filter && !scope.keepAll && !withWide
	return plan, nil
}

// countResult 是一次总数统计的结果。
type countResult struct {
	total int64
	err   error
}

// countHits 统计命中总数。
//
// 单独一个方法（而不是内联在 Search 里）是为了让总数查询能与列表查询并行：
// 两次查询都得扫表，串行执行耗时相加，并行后接近单次扫描的耗时。
func (s *Service) countHits(ctx context.Context, plan searchPlan) countResult {
	var total int64
	if err := s.pool.QueryRow(ctx, plan.countSQL, plan.countArgs...).Scan(&total); err != nil {
		return countResult{err: fmt.Errorf("统计检索结果失败：%w", err)}
	}
	return countResult{total: total}
}

// idMatchCandidates 生成漏洞 ID 的匹配候选串。
//
// 库里的编号口径不完全一致：CVE-/CNNVD-/CNVD- 这类前缀是大写，
// 而 GHSA- 之类保持入库时的大小写。因此对同一个输入给出两种候选：
//   - 归一后的串（domain.NormalizePrimaryID：已知前缀大写、其余保持原样）；
//   - 全大写的串（用户直接输入大写形式时命中）。
func idMatchCandidates(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 2)
	add := func(s string) {
		if s == "" {
			return
		}
		for _, exist := range out {
			if exist == s {
				return
			}
		}
		out = append(out, s)
	}
	add(domain.NormalizePrimaryID(raw))
	add(strings.ToUpper(raw))
	return out
}

// knownSourceNames 是库里出现过的数据来源名（小写）。
//
// 命中来源名与命中来源编号（source_id，如 GHSA-xxxx）是两回事：
// 来源名走 idx_vuln_sources_source_vuln 索引探针，
// 来源编号只能走 idx_vuln_sources_source_id，两者代价差一个数量级。
var knownSourceNames = map[string]bool{
	"cvelistv5": true,
	"nvd":       true,
	"osv":       true,
	"cnnvd":     true,
	"cnvd":      true,
	"avd":       true,
}

// sourceFilterIndexable 报告来源过滤能否走"来源名"形态
// （即能否用 idx_vuln_sources_source_vuln 做索引探针）。
func sourceFilterIndexable(raw string) bool {
	return knownSourceNames[strings.ToLower(strings.TrimSpace(raw))]
}

// appendSourceFilter 追加"按数据来源过滤"的 SQL 片段。
//
// 口径：vulnerability_sources.source 是数据来源名（nvd / cvelistv5 / osv / avd），
// 大小写不敏感；同时兼容直接填来源编号（source_id，如 GHSA-xxxx）。
//
// 形态一（来源名，命中已知来源名）：EXISTS 半连接，条件是
// (source, vulnerability_id) 的等值对，能走 idx_vuln_sources_source_vuln 索引探针，
// 与 idx_vuln_sort_published 的有序扫描配合时取当页 20 条约 36ms（真库 68 万行）。
//
// 形态二（其余输入）：来源名与来源编号两种口径一起匹配，
// 两边用 OR 连接，无法走单列索引探针，只能退化成哈希半连接
// （真库 68 万行约 2.6s）——来源编号本身是精确查询，命中集合通常很小。
//
// 注意：来源过滤的**总数**统计天然是重查询：候选集合有 30 多万条，
// 要与 68 万条漏洞做半连接才能数出「有多少条漏洞属于这个来源」。
// 索引把这条链路从 2.6s 压到 1.4s，再往下压需要改产品形态
// （异步计数或按来源维护物化计数），不属于检索层的优化范围。
func appendSourceFilter(args []any, raw string) ([]any, string) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return args, ""
	}
	if sourceFilterIndexable(name) {
		// 来源名大小写不敏感：库里统一小写，给出小写/原样/大写三种候选。
		names := make([]string, 0, 3)
		for _, c := range []string{strings.ToLower(name), name, strings.ToUpper(name)} {
			dup := false
			for _, exist := range names {
				if exist == c {
					dup = true
					break
				}
			}
			if !dup {
				names = append(names, c)
			}
		}
		args = append(args, names)
		nameArg := len(args)
		return args, fmt.Sprintf(` AND EXISTS (SELECT 1 FROM vulnerability_sources vs
    WHERE vs.source = ANY($%d::text[]) AND vs.vulnerability_id = v.id)`, nameArg)
	}
	// 来源名与来源编号两种口径一起匹配（兼容库里出现过的自定义来源名）。
	args = append(args, []string{strings.ToLower(name), name, strings.ToUpper(name)})
	nameArg := len(args)
	args = append(args, idMatchCandidates(name))
	idArg := len(args)
	return args, fmt.Sprintf(` AND (EXISTS (SELECT 1 FROM vulnerability_sources vs
    WHERE vs.source = ANY($%d::text[]) AND vs.vulnerability_id = v.id)
     OR EXISTS (SELECT 1 FROM vulnerability_sources vs
    WHERE vs.source_id = ANY($%d::text[]) AND vs.vulnerability_id = v.id))`, nameArg, idArg)
}

// fetchVersionRanks 查询这一页漏洞的版本命中类型。
//
// 窄列形态为了走索引没带 rk，这里按主键回查一次：
// 只针对当页几十条漏洞，算的是"命中元组里最好的那个类型"
// （exact > range > unknown），与 hits CTE 里的 max(k.rk) 口径一致。
func (s *Service) fetchVersionRanks(ctx context.Context, scope *productScope, vulnIDs []string) (map[string]int, error) {
	if len(vulnIDs) == 0 {
		return nil, nil
	}
	args := make([]any, 0, 5)
	args = append(args, scope.vendors, scope.products)
	vendorArg, productArg := len(args)-1, len(args)
	args = append(args, scope.keepKeys, scope.keepRanks)
	keyArg, rankArg := len(args)-1, len(args)
	args = append(args, vulnIDs)
	idArg := len(args)

	sql := fmt.Sprintf(`SELECT ap.vulnerability_id::text, max(k.rk) AS rk
  FROM affected_products ap
  JOIN unnest($%d::text[], $%d::text[]) AS c(vendor, product)
    ON ap.vendor = c.vendor AND ap.product = c.product
  JOIN unnest($%d::text[], $%d::int[]) AS k(key, rk)
    ON k.key = `+productTupleExpr+`
 WHERE ap.vulnerability_id = ANY($%d::text[]::uuid[])
 GROUP BY ap.vulnerability_id`, vendorArg, productArg, keyArg, rankArg, idArg)

	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("读取版本命中类型失败：%w", err)
	}
	defer rows.Close()

	ranks := make(map[string]int, len(vulnIDs))
	for rows.Next() {
		var (
			vid string
			rk  *int
		)
		if err := rows.Scan(&vid, &rk); err != nil {
			return nil, fmt.Errorf("读取版本命中类型失败：%w", err)
		}
		if rk != nil {
			ranks[vid] = *rk
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取版本命中类型失败：%w", err)
	}
	return ranks, nil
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

// normalizeSort 归一化排序方式，未识别取值一律按默认（published_desc）处理。
//
// 默认按发布时间倒序：不填任何检索条件时，返回的就是最近更新的漏洞；
// 检索页的排序下拉默认项与之保持一致。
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
		return SortPublishedDes
	}
}

// isUUID 判断字符串是否是合法 UUID。
func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
				return false
			}
		}
	}
	return true
}
