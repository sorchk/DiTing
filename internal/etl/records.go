// 本文件实现「某个数据源已入库记录明细」的查询（同步运维界面用）。
//
// 运维界面的「累计条数」是一个汇总数字（sync_state.records_total，累加的是抓取条数），
// 运维想确认「这个数字到底对应哪些漏洞」时，需要能翻到明细：
// 分页浏览、按名称/编号模糊搜索、按漏洞时间排序。
//
// 口径说明：
//   - 明细的数据来源是 vulnerability_sources（每个来源一行，指向 vulnerabilities 里的
//     漏洞），因此「明细条数」与「累计抓取条数」可能不等——后者是累加值，前者是实际落库行数。
//   - 「漏洞时间」指漏洞本身的发布时间（published_at）；也支持按最后修改时间（modified_at）排序。
//   - 关键字按空白拆词，每个词都要命中「名称（title）或编号（primary_id / source_id）」之一，
//     与检索模块的关键字口径保持一致（大小写不敏感的子串包含）。
//
// 性能取舍（真实库实测，OSV 约 37 万条、cvelistv5 约 44 万条）：
//   - 排序写成 "ORDER BY published_at DESC NULLS LAST" 时，PostgreSQL 用不上
//     idx_vuln_sort_published（索引是 published_at DESC，即 NULLS FIRST），
//     只能把整个来源的行排序一遍——OSV 首屏约 4.4 秒。
//   - 因此这里把排序拆成两段：先取「排序字段有值」的行（能走索引，OSV 首屏约 10 毫秒），
//     不够填满一页时再补「排序字段为空」的行（排在最后，量很小：全库只有 cvelistv5 的 4474 行
//     没有发布时间）。两段合起来的顺序与 NULLS LAST 完全一致。
//   - 总条数单独统计：没有关键字时只数 vulnerability_sources（不 join 漏洞表，OSV 约 0.2 秒），
//     有关键字时才带上漏洞表的过滤条件。
package etl

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 明细分页的默认与上限页大小。
const (
	// RecordsDefaultPageSize 是明细窗口默认每页条数（界面约定 20 条）。
	RecordsDefaultPageSize = 20
	// RecordsMaxPageSize 是明细窗口单页条数上限，避免一次拉太多。
	RecordsMaxPageSize = 100
)

// SourceRecord 是某个数据源已入库的一条漏洞记录。
type SourceRecord struct {
	// PrimaryID 是漏洞的规范编号（如 CVE-2024-1234）。
	PrimaryID string `json:"primary_id"`
	// SourceID 是来源自己的编号（如 OSV 的 GHSA-xxxx、CVE 列表里的原始编号）。
	SourceID string `json:"source_id"`
	// Title 是漏洞名称。
	Title string `json:"title"`
	// Severity 是危害等级（critical / high / medium / low / unknown）。
	Severity string `json:"severity"`
	// Status 是漏洞状态（affected / fixed / unaffected 等，来源没有则为 unknown）。
	Status string `json:"status"`
	// PublishedAt 是漏洞发布时间（可能为空）。
	PublishedAt *time.Time `json:"published_at"`
	// ModifiedAt 是漏洞最后修改时间（可能为空）。
	ModifiedAt *time.Time `json:"modified_at"`
}

// RecordsQuery 是明细查询条件。
type RecordsQuery struct {
	// Keyword 是模糊搜索词（匹配名称或编号），为空表示不过滤。
	Keyword string
	// Sort 是排序字段：published_at（默认）或 modified_at。
	Sort string
	// Order 是排序方向：desc（默认）或 asc。
	Order string
	// Page 是页码，从 1 开始。
	Page int
	// PageSize 是每页条数，默认 20。
	PageSize int
}

// RecordsResult 是明细查询结果。
type RecordsResult struct {
	// Items 是当前页的记录。
	Items []SourceRecord
	// Total 是该来源的记录总数（受关键字过滤影响）。
	Total int64
	// Page 是当前页码。
	Page int
	// PageSize 是每页条数。
	PageSize int
}

// ListSourceRecords 查询某个数据源已入库的漏洞明细。
//
// 分页从 1 开始；页大小超出上限时按上限截断。排序字段走白名单，
// 避免把用户输入拼进 ORDER BY。
func ListSourceRecords(ctx context.Context, pool *pgxpool.Pool, source string, q RecordsQuery) (RecordsResult, error) {
	if pool == nil {
		return RecordsResult{}, fmt.Errorf("未配置数据库连接池")
	}

	source = strings.ToLower(strings.TrimSpace(source))
	if source == "" {
		return RecordsResult{}, fmt.Errorf("来源不能为空")
	}

	page := q.Page
	if page < 1 {
		page = 1
	}
	pageSize := q.PageSize
	if pageSize <= 0 {
		pageSize = RecordsDefaultPageSize
	}
	if pageSize > RecordsMaxPageSize {
		pageSize = RecordsMaxPageSize
	}

	sortColumn, err := recordsSortColumn(q.Sort)
	if err != nil {
		return RecordsResult{}, err
	}
	order, err := recordsOrder(q.Order)
	if err != nil {
		return RecordsResult{}, err
	}

	where, args, hasKeyword := recordsFilters(source, q.Keyword)
	offset := (page - 1) * pageSize

	// 总条数与「排序字段有值」的那一段各有多少行。
	// 有关键字时一次扫描就能同时算出来（过滤条件必须带上漏洞表）；
	// 没有关键字时总数只数 vulnerability_sources（快得多），
	// 分段条数等到真的需要时再补算。
	total, countWithValue, err := countRecordsTotals(ctx, pool, source, where, args, hasKeyword, sortColumn)
	if err != nil {
		return RecordsResult{}, err
	}

	// 第一段：排序字段有值的行。这段能走 vulnerabilities 的发布时间索引，
	// 大来源也是毫秒级返回。
	items, err := listRecordsSegment(ctx, pool, where, args, sortColumn, order, pageSize, offset, true)
	if err != nil {
		return RecordsResult{}, err
	}

	// 第二段：排序字段为空的行，排在最后。第一段填不满本页时才需要；
	// 此时要先知道第一段一共有多少行，才能算准第二段该从第几行开始。
	if len(items) < pageSize {
		if countWithValue < 0 {
			countWithValue, err = countRecordsSegment(ctx, pool, where, args, sortColumn, true)
			if err != nil {
				return RecordsResult{}, err
			}
		}
		nullOffset := offset + len(items) - int(countWithValue)
		if nullOffset < 0 {
			nullOffset = 0
		}
		rest, err := listRecordsSegment(ctx, pool, where, args, sortColumn, order, pageSize-len(items), nullOffset, false)
		if err != nil {
			return RecordsResult{}, err
		}
		items = append(items, rest...)
	}

	return RecordsResult{Items: items, Total: total, Page: page, PageSize: pageSize}, nil
}

// recordsSortColumn 把排序字段映射到白名单列名。
func recordsSortColumn(sort string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(sort)) {
	case "", "published_at", "published":
		return "v.published_at", nil
	case "modified_at", "modified":
		return "v.modified_at", nil
	default:
		return "", fmt.Errorf("不支持的排序字段：%s", sort)
	}
}

// recordsOrder 把排序方向映射到 SQL 关键字。
func recordsOrder(order string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(order)) {
	case "", "desc":
		return "DESC", nil
	case "asc":
		return "ASC", nil
	default:
		return "", fmt.Errorf("不支持的排序方向：%s", order)
	}
}

// recordsFilters 拼出过滤条件与参数。
//
// 关键字按空白拆词，每个词都要命中标题或编号之一；编号既包括规范编号
// （primary_id），也包括来源自己的编号（source_id）。
func recordsFilters(source, keyword string) (where string, args []any, hasKeyword bool) {
	args = []any{source}
	where = "s.source = $1"

	tokens := strings.Fields(keyword)
	filters := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		args = append(args, "%"+escapeLikePattern(tok)+"%")
		filters = append(filters, fmt.Sprintf(
			"(v.title ILIKE $%d OR v.primary_id ILIKE $%d OR s.source_id ILIKE $%d)",
			len(args), len(args), len(args)))
	}
	if len(filters) > 0 {
		where += " AND " + strings.Join(filters, " AND ")
		hasKeyword = true
	}
	return where, args, hasKeyword
}

// listRecordsSegment 取一段明细。
//
// withValue 为 true 时取「排序字段有值」的行，按排序字段与编号排；
// 为 false 时取「排序字段为空」的行（排在最后，只按编号排）。
func listRecordsSegment(
	ctx context.Context,
	pool *pgxpool.Pool,
	where string,
	args []any,
	sortColumn string,
	order string,
	limit int,
	offset int,
	withValue bool,
) ([]SourceRecord, error) {
	nullCond := "IS NOT NULL"
	sortClause := fmt.Sprintf("%s %s, v.primary_id ASC", sortColumn, order)
	if !withValue {
		nullCond = "IS NULL"
		sortClause = "v.primary_id ASC"
	}

	listArgs := append(append([]any{}, args...), limit, offset)
	sql := fmt.Sprintf(`
		SELECT v.primary_id,
		       s.source_id,
		       COALESCE(v.title, ''),
		       COALESCE(v.severity, ''),
		       COALESCE(v.status, ''),
		       v.published_at,
		       v.modified_at
		  FROM vulnerability_sources s
		  JOIN vulnerabilities v ON v.id = s.vulnerability_id
		 WHERE %s AND %s %s
		 ORDER BY %s
		 LIMIT $%d OFFSET $%d`, where, sortColumn, nullCond, sortClause, len(args)+1, len(args)+2)

	rows, err := pool.Query(ctx, sql, listArgs...)
	if err != nil {
		return nil, fmt.Errorf("查询明细失败：%w", err)
	}
	defer rows.Close()

	items := make([]SourceRecord, 0, limit)
	for rows.Next() {
		var rec SourceRecord
		if err := rows.Scan(&rec.PrimaryID, &rec.SourceID, &rec.Title, &rec.Severity,
			&rec.Status, &rec.PublishedAt, &rec.ModifiedAt); err != nil {
			return nil, fmt.Errorf("查询明细失败：%w", err)
		}
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("查询明细失败：%w", err)
	}
	return items, nil
}

// countRecordsSegment 统计某一段的条数。
//
// withValue 为 true 时统计「排序字段有值」的行，为 false 时统计「排序字段为空」的行。
func countRecordsSegment(
	ctx context.Context,
	pool *pgxpool.Pool,
	where string,
	args []any,
	sortColumn string,
	withValue bool,
) (int64, error) {
	nullCond := "IS NOT NULL"
	if !withValue {
		nullCond = "IS NULL"
	}
	sql := fmt.Sprintf(`
		SELECT count(*)
		  FROM vulnerability_sources s
		  JOIN vulnerabilities v ON v.id = s.vulnerability_id
		 WHERE %s AND %s %s`, where, sortColumn, nullCond)

	var count int64
	if err := pool.QueryRow(ctx, sql, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计明细条数失败：%w", err)
	}
	return count, nil
}

// countRecordsTotals 统计明细总条数，并给出「排序字段有值」的那一段有多少行。
//
// 有关键字时，过滤条件必须带上漏洞表，于是一次扫描同时算两段条数（用 FILTER 聚合），
// 总数 = 两段之和。
// 没有关键字时，总数只数 vulnerability_sources（不 join 漏洞表，大来源也很快），
// 分段条数返回 -1 表示未知——只有翻到排序字段为空的那一段时才会用到它，
// 那时再补一次 join 统计即可。
func countRecordsTotals(
	ctx context.Context,
	pool *pgxpool.Pool,
	source string,
	where string,
	args []any,
	hasKeyword bool,
	sortColumn string,
) (total int64, countWithValue int64, err error) {
	if !hasKeyword {
		const sql = `SELECT count(*) FROM vulnerability_sources WHERE source = $1`
		if err := pool.QueryRow(ctx, sql, source).Scan(&total); err != nil {
			return 0, 0, fmt.Errorf("统计明细条数失败：%w", err)
		}
		return total, -1, nil
	}

	sql := fmt.Sprintf(`
		SELECT count(*) FILTER (WHERE %s IS NOT NULL),
		       count(*) FILTER (WHERE %s IS NULL)
		  FROM vulnerability_sources s
		  JOIN vulnerabilities v ON v.id = s.vulnerability_id
		 WHERE %s`, sortColumn, sortColumn, where)

	var withoutValue int64
	if err := pool.QueryRow(ctx, sql, args...).Scan(&countWithValue, &withoutValue); err != nil {
		return 0, 0, fmt.Errorf("统计明细条数失败：%w", err)
	}
	return countWithValue + withoutValue, countWithValue, nil
}

// escapeLikePattern 转义 LIKE 模式里的特殊字符，让关键字按字面量匹配。
//
// 口径与 internal/search/keyword.go 一致：ILIKE 的默认转义符是反斜杠，
// 先转义反斜杠本身，再转义 % 与 _。
func escapeLikePattern(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		`%`, `\%`,
		`_`, `\_`,
	)
	return r.Replace(s)
}
