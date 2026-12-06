package search

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 合规导出的筛选与行读取（设计文档 §9「导出」域、M3-03）。
//
// 口径说明：
//   - 产品与版本维度的筛选**完全复用检索服务的候选产品与版本元组逻辑**
//     （resolveProductScope / candidateVersionTuples），因此导出结果与
//     检索结果在同一组条件下口径一致，不会出现「检索得到但导不出」；
//   - 导出是一次性的重操作，允许走慢路径（关键字用 similarity() 而不是
//     能命中索引的 % 运算符），换取与检索一致的语义；
//   - 行数据以 pgx.Rows 流式返回，由调用方边读边写，5 万行不会全量进内存。

// ExportMaxRows 单次导出的行数上限（设计文档 C5）。
const ExportMaxRows = 50000

// ExportQuery 是一次合规导出的筛选条件。
//
// 与检索 Query 的差别：
//   - 没有分页（导出是一次性流式输出，行数受 ExportMaxRows 限制）；
//   - 多了等级与发布时间区间筛选（合规场景常按时间段抽检）；
//   - 不做语义增强与重排（导出要的是可追溯的确定性结果）。
type ExportQuery struct {
	// SoftwareName 产品名（可命中别名表）；为空则不按产品过滤。
	SoftwareName string
	// Version 目标版本（可空）；为空时不做版本过滤。
	Version string
	// Keyword 标题/描述关键词（可空）。
	Keyword string
	// Severities 等级过滤（可空）；取值形如 critical / high / medium / low / unknown。
	Severities []string
	// PublishedFrom 发布时间下界（可空，含）。
	PublishedFrom *time.Time
	// PublishedTo 发布时间上界（可空，含）。
	PublishedTo *time.Time
	// IncludeWithdrawn 为真时同时导出 withdrawn / rejected 记录。
	IncludeWithdrawn bool
	// Limit 行数上限；<=0 视为 ExportMaxRows，超过则截断。
	Limit int
}

// ExportSource 是某个来源对该漏洞的编号记录（用于导出时的编号可追溯）。
type ExportSource struct {
	Source   string `json:"source"`
	SourceID string `json:"source_id"`
}

// ExportRow 是一条导出行。
//
// 字段是「导出模板可以引用的源字段」的全集；具体导出哪些列由
// 字段映射（模板）决定，见 internal/export。
type ExportRow struct {
	ID          string
	PrimaryID   string
	Title       string
	Description string
	Severity    string
	CVSSV3Score *float64
	CVSSV4Score *float64
	PublishedAt *time.Time
	ModifiedAt  *time.Time
	Status      string
	VulnType    string
	CWEIDs      []string
	RefURLs     []string
	Sources     []ExportSource
	// AffectedProducts 受影响产品（vendor:product）。
	AffectedProducts []string
}

// ExportRows 按筛选条件取导出用的行，以流式游标返回。
//
// 调用方必须 Close 掉返回的 pgx.Rows。
func (s *Service) ExportRows(ctx context.Context, q ExportQuery) (pgx.Rows, error) {
	scope, err := s.resolveProductScope(ctx, q.SoftwareName, q.Version)
	if err != nil {
		return nil, err
	}
	sql, args, err := s.buildExportQuery(scope, q)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("查询导出数据失败：%w", err)
	}
	return rows, nil
}

// ExportCount 统计导出条件命中的总行数。
//
// 用途：单次导出有 50,000 行上限（C5）。命中更多时要**明确报错**，
// 让操作方缩小筛选条件分批导出 —— 合规清单被静默截断是事故。
func (s *Service) ExportCount(ctx context.Context, q ExportQuery) (int64, error) {
	scope, err := s.resolveProductScope(ctx, q.SoftwareName, q.Version)
	if err != nil {
		return 0, err
	}
	cte, where, args, err := s.exportParts(scope, q)
	if err != nil {
		return 0, err
	}
	sql := "SELECT count(*) FROM vulnerabilities v"
	if cte != "" {
		sql = "WITH " + cte + " " + sql
	}
	sql += " WHERE " + where

	var total int64
	if err := s.pool.QueryRow(ctx, sql, args...).Scan(&total); err != nil {
		return 0, fmt.Errorf("统计导出条数失败：%w", err)
	}
	return total, nil
}

// buildExportQuery 组装导出 SQL 与参数。
//
// 产品维度走与检索一致的 hits CTE；命中集合用 ANY 过滤，避免 Hash Join 全表扫描。
func (s *Service) buildExportQuery(scope *productScope, q ExportQuery) (string, []any, error) {
	cte, where, args, err := s.exportParts(scope, q)
	if err != nil {
		return "", nil, err
	}

	limit := q.Limit
	if limit <= 0 || limit > ExportMaxRows {
		limit = ExportMaxRows
	}
	args = append(args, limit)

	var sql string
	if cte != "" {
		sql = "WITH " + cte + "\nSELECT " + exportColumns +
			"\n  FROM vulnerabilities v\n WHERE " + where +
			"\n ORDER BY v.published_at DESC NULLS LAST, v.id\n LIMIT $" + fmt.Sprint(len(args))
	} else {
		sql = "SELECT " + exportColumns +
			"\n  FROM vulnerabilities v\n WHERE " + where +
			"\n ORDER BY v.published_at DESC NULLS LAST, v.id\n LIMIT $" + fmt.Sprint(len(args))
	}
	return sql, args, nil
}

// exportParts 组装导出 SQL 的三段：产品命中 CTE、筛选条件、参数。
//
// 参数顺序固定为 hits CTE 参数（$1..$n）在前、筛选条件依次往后，
// 占位符编号与参数顺序严格一致。
func (s *Service) exportParts(scope *productScope, q ExportQuery) (string, string, []any, error) {
	args := make([]any, 0, 8)

	var hitsCTE string
	if scope.filter {
		cte, hitArgs, err := exportHitsCTE(scope)
		if err != nil {
			return "", "", nil, err
		}
		hitsCTE = cte
		args = append(args, hitArgs...)
	}

	where := "TRUE"
	if scope.filter {
		where = "v.id = ANY(ARRAY(SELECT vid FROM hits))"
	}
	if !q.IncludeWithdrawn {
		where += " AND v.status = 'active'"
	}
	if len(q.Severities) > 0 {
		args = append(args, q.Severities)
		where += fmt.Sprintf(" AND v.severity = ANY($%d::text[])", len(args))
	}
	if q.PublishedFrom != nil {
		args = append(args, *q.PublishedFrom)
		where += fmt.Sprintf(" AND v.published_at >= $%d", len(args))
	}
	if q.PublishedTo != nil {
		args = append(args, *q.PublishedTo)
		where += fmt.Sprintf(" AND v.published_at <= $%d", len(args))
	}
	if q.Keyword != "" {
		// 与检索一致用 similarity() > 阈值（导出是重操作，允许慢路径）。
		args = append(args, q.Keyword)
		where += fmt.Sprintf(
			" AND similarity((coalesce(v.title,'') || ' ' || coalesce(v.description,'')), $%d) > $%d",
			len(args), len(args)+1)
		args = append(args, keywordSimilarityThreshold)
	}
	return hitsCTE, where, args, nil
}

// exportColumns 是导出行的列清单。
//
// 来源编号用子查询聚合成 JSON 数组：一次导出可能跨多个来源，
// 编号要逐条保留才能满足「编号可追溯」的合规要求。
const exportColumns = `v.id::text, v.primary_id,
       coalesce(v.title, ''), coalesce(v.description, ''), coalesce(v.severity, ''),
       v.cvss_v3_score, v.cvss_v4_score, v.published_at, v.modified_at, coalesce(v.status, ''),
       coalesce(v.vuln_type, ''), coalesce(v.cwe_ids, '{}'::text[]), coalesce(v.ref_urls, '{}'::text[]),
       COALESCE((SELECT json_agg(json_build_object('source', s.source, 'source_id', s.source_id)
                                  ORDER BY s.source, s.source_id)
                   FROM vulnerability_sources s WHERE s.vulnerability_id = v.id), '[]'::json) AS sources,
       COALESCE((SELECT string_agg(DISTINCT (ap.vendor || ':' || ap.product), ';' ORDER BY (ap.vendor || ':' || ap.product))
                   FROM affected_products ap WHERE ap.vulnerability_id = v.id), '') AS affected_products`

// exportHitsCTE 生成与检索一致的产品命中集合 CTE。
//
// 参数顺序固定为 vendors / products / keepKeys / keepRanks（按需），
// 调用方据此拼接后续参数。
func exportHitsCTE(scope *productScope) (string, []any, error) {
	args := make([]any, 0, 4)
	args = append(args, scope.vendors, scope.products)
	vendorArg, productArg := len(args)-1, len(args)
	if scope.keepAll {
		return fmt.Sprintf(`hits AS (
	SELECT ap.vulnerability_id AS vid, 1 AS rk
	  FROM affected_products ap
	  JOIN unnest($%d::text[], $%d::text[]) AS c(vendor, product)
	    ON ap.vendor = c.vendor AND ap.product = c.product
	 GROUP BY ap.vulnerability_id)`, vendorArg, productArg), args, nil
	}
	args = append(args, scope.keepKeys, scope.keepRanks)
	keyArg, rankArg := len(args)-1, len(args)
	return fmt.Sprintf(`hits AS (
	SELECT ap.vulnerability_id AS vid, max(k.rk) AS rk
	  FROM affected_products ap
	  JOIN unnest($%d::text[], $%d::text[]) AS c(vendor, product)
	    ON ap.vendor = c.vendor AND ap.product = c.product
	  JOIN unnest($%d::text[], $%d::int[]) AS k(key, rk)
	    ON k.key = `+productTupleExpr+`
	 GROUP BY ap.vulnerability_id)`, vendorArg, productArg, keyArg, rankArg), args, nil
}

// ScanExportRow 从导出游标读取一行。
func ScanExportRow(rows pgx.Rows) (ExportRow, error) {
	var (
		row      ExportRow
		sources  []byte
		products string
	)
	if err := rows.Scan(
		&row.ID, &row.PrimaryID, &row.Title, &row.Description, &row.Severity,
		&row.CVSSV3Score, &row.CVSSV4Score, &row.PublishedAt, &row.ModifiedAt,
		&row.Status, &row.VulnType, &row.CWEIDs, &row.RefURLs, &sources,
		&products); err != nil {
		return ExportRow{}, err
	}
	if len(sources) > 0 {
		if err := json.Unmarshal(sources, &row.Sources); err != nil {
			return ExportRow{}, fmt.Errorf("解析来源编号失败：%w", err)
		}
	}
	if products != "" {
		row.AffectedProducts = strings.Split(products, ";")
	}
	return row, nil
}
