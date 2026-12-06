// 语义检索（M2-03）与降级标记（M2-04）。
//
// 设计依据：docs/superpowers/specs/2026-12-04-diting-design.md §11「语义检索（可选）」：
//   - 查询文本 = software_name + version（或 keyword）→ Embedding REST
//     → pgvector 余弦 top-K（K=50）→ 与结构化结果做加权融合
//     （**结构化命中优先，向量结果补充召回**）→ 排序；
//   - 未配置 Embedding、调用失败或超时 → 回退纯工程结果，degraded=true，
//     degraded_reason 分别为 embedding_not_configured / embedding_unavailable / embedding_timeout；
//   - 向量未就绪的记录不参与语义检索；
//   - 首次全量回填未完成时语义检索整体不可用 → degraded_reason=embedding_rebuilding。
package search

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// 增强状态取值（§11「enhancement_status」）。
const (
	// EnhancementNone 表示未生效任何增强。
	EnhancementNone = "none"
	// EnhancementEmbedding 表示语义检索生效（Rerank 属 M3，暂不出现）。
	EnhancementEmbedding = "embedding"
	// EnhancementEmbeddingRerank 表示语义 + 重排都生效（M3 才会出现）。
	EnhancementEmbeddingRerank = "embedding_rerank"
)

// 降级原因取值（§11 / §8.3 的闭集）。
const (
	// DegradedEmbeddingNotConfigured 未配置向量服务。
	DegradedEmbeddingNotConfigured = "embedding_not_configured"
	// DegradedEmbeddingUnavailable 向量服务不可用或返回异常。
	DegradedEmbeddingUnavailable = "embedding_unavailable"
	// DegradedEmbeddingTimeout 向量服务超时。
	DegradedEmbeddingTimeout = "embedding_timeout"
	// DegradedEmbeddingRebuilding 首次全量回填未完成或索引正在重建（D19 / C8）。
	DegradedEmbeddingRebuilding = "embedding_rebuilding"
)

// Embedder 是语义检索需要的向量客户端能力（*embedding.Client 满足它）。
type Embedder interface {
	// Embed 对一批文本求向量，返回顺序与输入一致。
	Embed(ctx context.Context, texts []string) ([][]float32, error)
	// Dim 返回期望的向量维度。
	Dim() int
	// Model 返回向量模型名。
	Model() string
}

// semanticTopK 是语义召回条数（§11：pgvector 余弦 top-K，K=50）。
const semanticTopK = 50

// semanticEfSearch 是语义召回时的 hnsw.ef_search 取值。
// 取 100 而不是默认的 40：实测 recall@50 从 0.607 提升到 0.750、recall@10 到 1.000，
// 代价是 P95 从 13ms 升到 16.6ms（详见 docs/perf/hnsw-benchmark.md）。
const semanticEfSearch = 100

// semanticCandidate 是一条语义召回的候选。
type semanticCandidate struct {
	vulnID     string
	distance   float64
	similarity float64
}

// semanticSearch 用查询向量做余弦 top-K 召回，返回按相似度降序的漏洞 ID。
//
// 返回的 error 已分类：调用方据此决定 degraded_reason。
func (s *Service) semanticSearch(ctx context.Context, q Query) ([]semanticCandidate, error) {
	if s.embedder == nil {
		return nil, errEmbeddingNotConfigured
	}

	text := semanticQueryText(q)
	if text == "" {
		return nil, errEmbeddingNotConfigured
	}

	vecs, err := s.embedder.Embed(ctx, []string{text})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			return nil, errEmbeddingTimeout
		}
		return nil, fmt.Errorf("%w: %v", errEmbeddingUnavailable, err)
	}
	if len(vecs) != 1 || len(vecs[0]) == 0 {
		return nil, errEmbeddingUnavailable
	}
	vec := vecs[0]
	if len(vec) != s.embedder.Dim() {
		return nil, fmt.Errorf("%w: 维度不符（期望 %d，实际 %d）",
			errEmbeddingUnavailable, s.embedder.Dim(), len(vec))
	}

	// 余弦距离用 pgvector 的 <=> 运算符，配合 HNSW 索引（vector_cosine_ops）。
	// 排序用「距离升序」= 相似度降序；同时只取有向量的行（向量未就绪不参与）。
	//
	// hnsw.ef_search 默认 40 时 recall@50 只有 0.607，语义召回会漏掉一批真邻居；
	// 实测（docs/perf/hnsw-benchmark.md）ef_search=100 时 recall@10=1.000、
	// recall@50=0.750，P95 16.6ms，仍远低于 M2 的 800ms 验收线，故这里显式提高。
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: 开启语义召回事务失败: %v", errEmbeddingUnavailable, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SET LOCAL hnsw.ef_search = "+strconv.Itoa(semanticEfSearch)); err != nil {
		return nil, fmt.Errorf("%w: 设置 hnsw.ef_search 失败: %v", errEmbeddingUnavailable, err)
	}

	rows, err := tx.Query(ctx, `
		SELECT v.id::text, v.embedding <=> $1::vector AS distance
		  FROM vulnerabilities v
		 WHERE v.embedding IS NOT NULL
		   AND v.status = 'active'
		 ORDER BY v.embedding <=> $1::vector
		 LIMIT $2`, FormatVectorLiteral(vec), semanticTopK)
	if err != nil {
		return nil, fmt.Errorf("%w: 语义召回查询失败: %v", errEmbeddingUnavailable, err)
	}
	defer rows.Close()

	out := make([]semanticCandidate, 0, semanticTopK)
	for rows.Next() {
		var c semanticCandidate
		if err := rows.Scan(&c.vulnID, &c.distance); err != nil {
			return nil, fmt.Errorf("%w: 读取语义召回结果失败: %v", errEmbeddingUnavailable, err)
		}
		c.similarity = 1 - c.distance
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: 读取语义召回结果失败: %v", errEmbeddingUnavailable, err)
	}
	return out, nil
}

// semanticSearchInPool 在给定的漏洞 ID 集合内做向量余弦召回。
//
// 高精度管线（precision.go）先圈死「产品硬范围」，再在范围内做向量召回：
// 语义只用于**范围内**的排序，不用于扩大范围。
//
// 候选集小（≤500）时直接扫向量列即可，不必走 HNSW 索引。
func (s *Service) semanticSearchInPool(ctx context.Context, ids []string, text string, k int) ([]semanticCandidate, error) {
	if s.embedder == nil {
		return nil, errEmbeddingNotConfigured
	}
	text = strings.TrimSpace(text)
	if text == "" || len(ids) == 0 {
		return nil, errEmbeddingNotConfigured
	}
	if k <= 0 {
		k = semanticTopK
	}

	vecs, err := s.embedder.Embed(ctx, []string{text})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			return nil, errEmbeddingTimeout
		}
		return nil, fmt.Errorf("%w: %v", errEmbeddingUnavailable, err)
	}
	if len(vecs) != 1 || len(vecs[0]) == 0 {
		return nil, errEmbeddingUnavailable
	}
	vec := vecs[0]
	if len(vec) != s.embedder.Dim() {
		return nil, fmt.Errorf("%w: 维度不符（期望 %d，实际 %d）",
			errEmbeddingUnavailable, s.embedder.Dim(), len(vec))
	}

	rows, err := s.pool.Query(ctx, `
		SELECT v.id::text, v.embedding <=> $1::vector AS distance
		  FROM vulnerabilities v
		 WHERE v.embedding IS NOT NULL
		   AND v.status = 'active'
		   AND v.id = ANY($2::text[]::uuid[])
		 ORDER BY v.embedding <=> $1::vector
		 LIMIT $3`, FormatVectorLiteral(vec), ids, k)
	if err != nil {
		return nil, fmt.Errorf("%w: 语义召回查询失败: %v", errEmbeddingUnavailable, err)
	}
	defer rows.Close()

	out := make([]semanticCandidate, 0, k)
	for rows.Next() {
		var c semanticCandidate
		if err := rows.Scan(&c.vulnID, &c.distance); err != nil {
			return nil, fmt.Errorf("%w: 读取语义召回结果失败: %v", errEmbeddingUnavailable, err)
		}
		c.similarity = 1 - c.distance
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: 读取语义召回结果失败: %v", errEmbeddingUnavailable, err)
	}
	return out, nil
}

// semanticQueryText 构造送去向量化的查询文本。
//
// 口径（§11）：software_name + version；没有软件名时退回 keyword。
// 两者都有时以软件名为主、keyword 作为补充语境——这正是「软件+版本有没有漏洞」
// 这个核心问题的表述方式。
func semanticQueryText(q Query) string {
	parts := make([]string, 0, 3)
	if s := strings.TrimSpace(q.SoftwareName); s != "" {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(q.Version); s != "" && len(parts) > 0 {
		parts = append(parts, s)
	}
	if s := strings.TrimSpace(q.Keyword); s != "" {
		parts = append(parts, s)
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// applySemanticEnhancement 把语义召回结果融合进结构化结果，并给出增强状态与降级原因。
//
// 融合口径（§11「结构化命中优先，向量结果补充召回」）：
//  1. 结构化结果保持原有顺序与分页（它们已经过版本判定与排序，是权威集合）；
//  2. 语义召回的条目里，结构化没有命中的才作为「补充召回」追加到结果尾部，
//     并按相似度降序排列；
//  3. 补充召回的数量受当前页大小约束——不改变 total 的语义，只填充当页空位。
//
// 返回值 res 已被就地修改。
func (s *Service) applySemanticEnhancement(ctx context.Context, q Query, res *Result) {
	if s.embedder == nil {
		res.Degraded = true
		res.DegradedReason = DegradedEmbeddingNotConfigured
		return
	}
	if len(res.Items) > 0 {
		// 语义检索有前置依赖：回填未完成时索引不可信，直接降级（§11 第四条）。
		// 但只在结果集非空时检查——空结果不需要语义补充，也无从判断回填状态。
		rebuilding, err := s.embeddingRebuilding(ctx)
		if err == nil && rebuilding {
			res.Degraded = true
			res.DegradedReason = DegradedEmbeddingRebuilding
			return
		}
	}

	cands, err := s.semanticSearch(ctx, q)
	if err != nil {
		res.Degraded = true
		res.DegradedReason = degradedReasonOf(err)
		return
	}

	seen := make(map[string]struct{}, len(res.Items))
	for _, it := range res.Items {
		seen[it.PrimaryID] = struct{}{}
	}

	// 只把结构化集合里没有的补充召回带进来；数量上限取当前页大小。
	limit := res.PageSize
	if limit <= 0 {
		limit = defaultPageSize
	}
	addition := make([]string, 0, limit)
	for _, c := range cands {
		if len(addition) >= limit {
			break
		}
		if _, ok := seen[c.vulnID]; ok {
			continue
		}
		addition = append(addition, c.vulnID)
	}
	if len(addition) > 0 {
		extra, err := s.fetchItemsByID(ctx, addition)
		if err != nil {
			res.Degraded = true
			res.DegradedReason = DegradedEmbeddingUnavailable
			return
		}
		res.Items = append(res.Items, extra...)
	}

	res.EnhancementStatus = EnhancementEmbedding
}

// degradedReasonOf 把语义检索的错误映射成降级原因闭集里的取值。
func degradedReasonOf(err error) string {
	switch {
	case errors.Is(err, errEmbeddingNotConfigured):
		return DegradedEmbeddingNotConfigured
	case errors.Is(err, errEmbeddingTimeout):
		return DegradedEmbeddingTimeout
	case errors.Is(err, errEmbeddingUnavailable):
		return DegradedEmbeddingUnavailable
	default:
		return DegradedEmbeddingUnavailable
	}
}

// embeddingRebuilding 判断「首次全量回填未完成」或「索引正在重建」。
//
// 判据（D19 / C8）：embedding_jobs 里还有 pending 或 processing 的任务。
// 回填完成（pending = 0）之后语义检索才可信；否则索引里只有一部分向量，
// 召回率会明显偏低，而这种「偏低」无法从单次查询里看出来——必须显式降级告知。
func (s *Service) embeddingRebuilding(ctx context.Context) (bool, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM embedding_jobs WHERE status IN ('pending','processing')`).Scan(&n)
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// fetchItemsByID 按漏洞 ID 批量取检索结果项（用于语义补充召回）。
//
// 与结构化主查询的宽列回表口径一致：只取当前页几十行，不整批拉回。
func (s *Service) fetchItemsByID(ctx context.Context, ids []string) ([]Item, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT v.id::text, v.primary_id, v.title, v.severity, v.cvss_v3_score,
		       v.published_at, v.status, v.description
		  FROM vulnerabilities v
		 WHERE v.id = ANY($1::text[]::uuid[])
		   AND v.status = 'active'`, ids)
	if err != nil {
		return nil, fmt.Errorf("读取语义补充召回详情失败：%w", err)
	}
	defer rows.Close()

	byID := make(map[string]Item, len(ids))
	for rows.Next() {
		var (
			id        string
			it        Item
			title     *string
			severity  *string
			desc      *string
			score     *float64
			published *time.Time
		)
		if err := rows.Scan(&id, &it.PrimaryID, &title, &severity, &score, &published,
			&it.Status, &desc); err != nil {
			return nil, fmt.Errorf("读取语义补充召回详情失败：%w", err)
		}
		if title != nil {
			it.Title = *title
		}
		if severity != nil {
			it.Severity = *severity
		}
		if desc != nil {
			it.Description = *desc
		}
		it.CVSSV3Score = score
		it.PublishedAt = published
		it.SourceIDs = []string{}
		// 语义补充召回没有经过版本判定：标 unknown（不得声称命中）。
		it.VersionMatch = "unknown"
		byID[id] = it
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取语义补充召回详情失败：%w", err)
	}

	out := make([]Item, 0, len(ids))
	for _, id := range ids {
		if it, ok := byID[id]; ok {
			out = append(out, it)
		}
	}
	return out, nil
}

// 语义检索的分类错误：调用方用 errors.Is 区分 degraded_reason。
var (
	errEmbeddingNotConfigured = errors.New("embedding not configured")
	errEmbeddingUnavailable   = errors.New("embedding unavailable")
	errEmbeddingTimeout       = errors.New("embedding timeout")
)

// isTimeoutErr 判断错误是否是超时（兼容 net.Error 与包装错误）。
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var t interface{ Timeout() bool }
	if errors.As(err, &t) {
		return t.Timeout()
	}
	return false
}

// FormatVectorLiteral 把向量格式化为 pgvector 文本字面量。
//
// 为什么放在本包而不是 embedding 包：检索侧只需要「字面量」这一个能力，
// 不引入对 embedding 包的依赖，避免 search ↔ embedding 形成不必要的耦合。
func FormatVectorLiteral(v []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconvFormat(f))
	}
	b.WriteByte(']')
	return b.String()
}

// sqlNullString 便于把 *string 归一成空串。
func sqlNullString(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

// errNoRows 是 pgx.ErrNoRows 的包内别名，避免在各处重复导入。
var errNoRows = pgx.ErrNoRows

// strconvFormat 把 float32 格式化为 pgvector 可解析的十进制文本。
func strconvFormat(f float32) string {
	return strconv.FormatFloat(float64(f), 'f', -1, 32)
}
