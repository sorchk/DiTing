// 重排（Rerank，M3-01）与相关降级标记。
//
// 设计依据：docs/superpowers/specs/2026-12-04-diting-design.md §11「Rerank（可选）」与 D14：
//   - Rerank 是**可选增强**：只有调用方显式开启才调用，未配置 / 超时 / 出错时
//     保留原排序并标记 degraded，绝不让检索整体失败；
//   - 降级原因闭集新增三项：rerank_not_configured / rerank_timeout / rerank_error；
//   - enhancement_status 在语义与重排都生效时为 embedding_rerank；
//   - 重排只对**当页候选**做重排，不改变 total 语义，也不引入第二套排序逻辑。
package search

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"
)

// 增强状态取值：EnhancementNone / EnhancementEmbedding / EnhancementEmbeddingRerank
// 定义在 semantic.go（语义检索侧），这里只补充「只有重排」的情形。
const (
	// EnhancementRerank 表示只生效了重排（未开启语义检索）。
	EnhancementRerank = "rerank"
)

// 降级原因取值（M3-01 补充的重排相关三项）。
const (
	// DegradedRerankNotConfigured 未配置重排服务。
	DegradedRerankNotConfigured = "rerank_not_configured"
	// DegradedRerankTimeout 重排服务超时。
	DegradedRerankTimeout = "rerank_timeout"
	// DegradedRerankError 重排服务返回异常或调用失败。
	DegradedRerankError = "rerank_error"
)

// rerankTimeout 是重排调用的硬性超时上限（设计文档 G3 / §576：Rerank 内部超时 3s）。
//
// 为什么是硬上限而不是读配置：检索是同步接口，超过 3s 的重排对用户没有意义，
// 与其让请求挂住不如保留原排序并降级。设置页的 rerank.timeout 只影响
// 连通性测试与客户端自身的请求超时，两者取更短的那个生效。
const rerankTimeout = 3 * time.Second

// rerankDocMaxRunes 是送入重排模型的单条文档最大字符数。
//
// 描述字段可能很长，全量送进去既拖慢速度也让模型噪声变大；
// 截断到标题 + 描述开头即可保留判别信息。
const rerankDocMaxRunes = 512

// Reranker 是检索服务需要的重排能力（*rerank.Client 满足它）。
//
// 返回的分数与传入的 documents 一一对应、顺序一致：调用方不需要理解
// 服务端返回的 index 字段。
type Reranker interface {
	// Rerank 对一批候选文档打分，分数越高越相关。
	Rerank(ctx context.Context, query string, documents []string) ([]float64, error)
}

// applyRerank 对当页结果做重排，并给出增强状态与降级原因。
//
// 返回值 res 已被就地修改。任何异常都只降级、不报错——纯工程结果永远可用。
func (s *Service) applyRerank(ctx context.Context, q Query, res *Result) {
	if s.reranker == nil {
		s.markDegraded(res, DegradedRerankNotConfigured)
		return
	}
	if len(res.Items) == 0 {
		// 没有候选就没有可重排的内容，也不该因为「没配重排」而报降级。
		return
	}

	query := rerankQueryText(q)
	if query == "" {
		s.markDegraded(res, DegradedRerankNotConfigured)
		return
	}

	docs := make([]string, 0, len(res.Items))
	for _, it := range res.Items {
		docs = append(docs, rerankDocument(it))
	}

	callCtx, cancel := context.WithTimeout(ctx, rerankTimeout)
	defer cancel()

	scores, err := s.reranker.Rerank(callCtx, query, docs)
	if err != nil {
		s.markDegraded(res, rerankDegradedReason(err))
		return
	}
	if len(scores) != len(docs) {
		// 分数条数与候选数对不上：宁可保留原排序，也不做半截重排。
		s.markDegraded(res, DegradedRerankError)
		return
	}

	// 按分数降序稳定重排（同分保持原顺序，避免每次刷新顺序乱跳）。
	order := make([]int, len(docs))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		return scores[order[a]] > scores[order[b]]
	})

	items := make([]Item, 0, len(res.Items))
	for _, idx := range order {
		items = append(items, res.Items[idx])
	}
	res.Items = items

	switch res.EnhancementStatus {
	case EnhancementEmbedding:
		res.EnhancementStatus = EnhancementEmbeddingRerank
	default:
		res.EnhancementStatus = EnhancementRerank
	}
}

// markDegraded 标记降级。
//
// 只保留**第一个**降级原因：先发生的阶段（语义检索早于重排）更接近根因，
// 后续阶段的降级不覆盖它，否则调用方看到的永远是最后一个症状。
func (s *Service) markDegraded(res *Result, reason string) {
	if res.Degraded {
		return
	}
	res.Degraded = true
	res.DegradedReason = reason
}

// rerankDegradedReason 把重排错误映射成降级原因闭集里的取值。
func rerankDegradedReason(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded), isTimeoutErr(err):
		return DegradedRerankTimeout
	default:
		return DegradedRerankError
	}
}

// rerankQueryText 构造送去重排的查询文本。
//
// 与语义检索同口径：软件名 + 版本（+ 关键字）。
func rerankQueryText(q Query) string {
	return semanticQueryText(q)
}

// rerankDocument 把一条检索结果拼成送入重排模型的文档文本。
func rerankDocument(it Item) string {
	parts := make([]string, 0, 2)
	if title := strings.TrimSpace(it.Title); title != "" {
		parts = append(parts, title)
	}
	if desc := strings.TrimSpace(it.Description); desc != "" {
		parts = append(parts, desc)
	}
	text := strings.Join(parts, "\n")
	return truncateRunes(text, rerankDocMaxRunes)
}

// truncateRunes 按字符截断字符串（不切断 UTF-8 字符）。
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max])
}
