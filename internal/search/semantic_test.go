package search

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/testsupport"
)

// fakeEmbedder 是测试用的固定向量客户端。
type fakeEmbedder struct {
	dim   int
	model string
	vec   []float32
	err   error
	// skip 为真表示模拟「服务不可用」：返回 nil 向量且不报错。
	calls int
}

func (f *fakeEmbedder) Dim() int      { return f.dim }
func (f *fakeEmbedder) Model() string { return f.model }

func (f *fakeEmbedder) Embed(_ context.Context, texts []string) ([][]float32, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := make([][]float32, len(texts))
	for i := range texts {
		out[i] = f.vec
	}
	return out, nil
}

// newSemanticPool 建隔离库、跑迁移并插入两条已带向量的漏洞。
func newSemanticPool(t *testing.T) (*pgxpool.Pool, string, string) {
	t.Helper()
	pool := newSearchPool(t)

	// 两条漏洞：A 与查询向量同向（相似度 1），B 正交（相似度 0）。
	// 刻意让 B 的 cvss 更高，验证「结构化优先 vs 语义补充」的融合口径：
	// 语义检索不应把 B 顶到 A 前面（结构化排序仍然生效），
	// 但 A 应因语义命中而进入结果并被标记。
	a := insertVecVuln(t, pool, "CVE-2024-9001", "apache log4j 远程代码执行", 6.0, basisVector(0))
	b := insertVecVuln(t, pool, "CVE-2024-9002", "openssl 证书校验缺陷", 9.8, basisVector(1))
	return pool, a, b
}

// insertVecVuln 插入一条带向量的漏洞，返回 primary_id。
func insertVecVuln(t *testing.T, pool *pgxpool.Pool, primaryID, title string, cvss float64, vec string) string {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `
		INSERT INTO vulnerabilities (primary_id, title, description, severity, cvss_v3_score, status,
			embedding, embedding_model, embedded_at)
		VALUES ($1,$2,$3,'high',$4,'active',$5::vector,'test-model',NOW())`,
		primaryID, title, title+" 的描述文本", cvss, vec); err != nil {
		t.Fatalf("插入带向量的漏洞失败：%v", err)
	}
	return primaryID
}

func TestSearchSemanticFusionMarksEnhancement(t *testing.T) {
	pool, a, b := newSemanticPool(t)
	ctx := context.Background()

	emb := &fakeEmbedder{dim: vectorDim, model: "test-model", vec: basisVec(0)}
	svc := NewWithEmbedder(pool, emb)

	res, err := svc.Search(ctx, Query{
		Keyword:        "远程代码执行",
		EnableSemantic: true,
	})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if res.EnhancementStatus != EnhancementEmbedding {
		t.Errorf("enhancement_status 应为 %s，实际 %q", EnhancementEmbedding, res.EnhancementStatus)
	}
	if res.Degraded {
		t.Errorf("语义检索成功时不应 degraded（原因 %q）", res.DegradedReason)
	}
	if emb.calls == 0 {
		t.Error("开启语义检索时应调用向量服务")
	}

	// 语义结果补充召回：A 与查询同向，必须出现在结果里。
	found := false
	for _, it := range res.Items {
		if it.PrimaryID == a {
			found = true
		}
	}
	if !found {
		t.Fatalf("语义命中项 %s 应出现在结果中，实际 %+v", a, res.Items)
	}
	// B 与查询正交，语义上不该被召回；即使结构化命中，也不应因为语义而上浮。
	if len(res.Items) > 0 && res.Items[0].PrimaryID == b {
		t.Errorf("结构化优先：正交向量项不应排在首位，实际首位 %s", res.Items[0].PrimaryID)
	}
}

func TestSearchSemanticNotConfiguredDegrades(t *testing.T) {
	pool, _, _ := newSemanticPool(t)
	ctx := context.Background()

	// 未注入 embedder = 未配置向量服务。
	svc := New(pool)
	res, err := svc.Search(ctx, Query{Keyword: "远程代码执行", EnableSemantic: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded {
		t.Fatal("未配置向量服务时应 degraded")
	}
	if res.DegradedReason != DegradedEmbeddingNotConfigured {
		t.Errorf("degraded_reason 应为 %s，实际 %q", DegradedEmbeddingNotConfigured, res.DegradedReason)
	}
	if res.EnhancementStatus != EnhancementNone {
		t.Errorf("回退后 enhancement_status 应为 none，实际 %q", res.EnhancementStatus)
	}
	// 结构化结果必须照常返回（回退不是失败）。
	if len(res.Items) == 0 {
		t.Error("回退后仍应返回结构化结果")
	}
}

func TestSearchSemanticTimeoutDegrades(t *testing.T) {
	pool, _, _ := newSemanticPool(t)
	ctx := context.Background()

	emb := &fakeEmbedder{dim: vectorDim, model: "test-model", err: errors.New("context deadline exceeded")}
	svc := NewWithEmbedder(pool, emb)
	res, err := svc.Search(ctx, Query{Keyword: "远程代码执行", EnableSemantic: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded {
		t.Fatal("向量服务出错时应 degraded")
	}
	if res.DegradedReason != DegradedEmbeddingUnavailable {
		t.Errorf("degraded_reason 应为 %s，实际 %q", DegradedEmbeddingUnavailable, res.DegradedReason)
	}
	if len(res.Items) == 0 {
		t.Error("回退后仍应返回结构化结果")
	}
}

func TestSearchSemanticRebuildingDegrades(t *testing.T) {
	pool, _, _ := newSemanticPool(t)
	ctx := context.Background()

	// 人为造出「还有待办任务」= 首次全量回填未完成。
	if _, err := pool.Exec(ctx, `
		INSERT INTO embedding_jobs (vulnerability_id, status, updated_at)
		SELECT id, 'pending', NOW() FROM vulnerabilities LIMIT 1
		ON CONFLICT (vulnerability_id) DO UPDATE SET status='pending', updated_at=NOW()`); err != nil {
		t.Fatalf("写入待办任务失败：%v", err)
	}

	emb := &fakeEmbedder{dim: vectorDim, model: "test-model", vec: basisVec(0)}
	svc := NewWithEmbedder(pool, emb)
	res, err := svc.Search(ctx, Query{Keyword: "远程代码执行", EnableSemantic: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded {
		t.Fatal("回填未完成时应 degraded")
	}
	if res.DegradedReason != DegradedEmbeddingRebuilding {
		t.Errorf("degraded_reason 应为 %s，实际 %q", DegradedEmbeddingRebuilding, res.DegradedReason)
	}
	if emb.calls != 0 {
		t.Error("回填未完成时不应调用向量服务")
	}
}

func TestSearchSemanticDisabledByDefault(t *testing.T) {
	pool, _, _ := newSemanticPool(t)
	ctx := context.Background()

	emb := &fakeEmbedder{dim: vectorDim, model: "test-model", vec: basisVec(0)}
	svc := NewWithEmbedder(pool, emb)
	res, err := svc.Search(ctx, Query{Keyword: "远程代码执行"})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if res.EnhancementStatus != EnhancementNone {
		t.Errorf("未开启语义检索时 enhancement_status 应为 none，实际 %q", res.EnhancementStatus)
	}
	if res.Degraded {
		t.Error("未开启语义检索不应 degraded")
	}
	if emb.calls != 0 {
		t.Error("未开启语义检索时不应调用向量服务")
	}
}

func TestSearchSemanticEmptyVector(t *testing.T) {
	pool, _, _ := newSemanticPool(t)
	ctx := context.Background()

	emb := &fakeEmbedder{dim: vectorDim, model: "test-model", vec: nil}
	svc := NewWithEmbedder(pool, emb)
	res, err := svc.Search(ctx, Query{Keyword: "远程代码执行", EnableSemantic: true})
	if err != nil {
		t.Fatalf("Search 返回错误：%v", err)
	}
	if !res.Degraded {
		t.Fatal("向量服务返回空向量时应 degraded")
	}
	if res.DegradedReason != DegradedEmbeddingUnavailable {
		t.Errorf("degraded_reason 应为 %s，实际 %q", DegradedEmbeddingUnavailable, res.DegradedReason)
	}
}

// 保证 fakeEmbedder 满足 Embedder 接口。
var _ Embedder = (*fakeEmbedder)(nil)

// 避免 time 未使用（部分用例在别处用到时间）。
var _ = time.Second

var _ = testsupport.RequireVector

// vectorDim 与迁移 0007 的向量列维度一致（vector(1024)）。
const vectorDim = 1024

// basisVec 返回第 idx 维为 1、其余为 0 的向量（用于构造正交/同向用例）。
func basisVec(idx int) []float32 {
	v := make([]float32, vectorDim)
	if idx >= 0 && idx < vectorDim {
		v[idx] = 1
	}
	return v
}

// basisVector 返回第 idx 维为 1 的 pgvector 文本字面量。
func basisVector(idx int) string {
	parts := make([]string, vectorDim)
	for i := range parts {
		if i == idx {
			parts[i] = "1"
			continue
		}
		parts[i] = "0"
	}
	return "[" + strings.Join(parts, ",") + "]"
}
