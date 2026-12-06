//go:build hnswbench

// Package bench 是面向真实数据规模的压测套件（不进常规单测）。
//
// 用法：
//
//	DATABASE_URL=postgres://... EMBEDDING_BASE_URL=... EMBEDDING_MODEL=bge-m3 \
//	  go test -tags hnswbench -run TestHNSWBenchmark ./internal/search/bench/ -v -timeout 30m
//
// 它测三件事（M2-07 的验收口径）：
//  1. HNSW 近似检索的延迟分布（P50/P95/P99），并与暴力精确检索对比；
//  2. 近似检索的召回质量（recall@10 / recall@50，对暴力结果取交集）；
//  3. 索引与列的体积，用来核对部署文档里的磁盘预算。
package bench

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/diting/diting/internal/embedding"
	"github.com/jackc/pgx/v5/pgxpool"
)

// benchQueries 是贴近真实使用的检索词：产品 + 漏洞类型、纯关键字、以及 CVE 编号。
var benchQueries = []string{
	"nginx 缓冲区溢出",
	"OpenSSL 远程代码执行",
	"kubernetes 权限提升",
	"WordPress 插件 SQL 注入",
	"Fortinet 认证绕过",
	"log4j 远程代码执行",
	"Apache 反序列化漏洞",
	"泛微 OA 文件上传",
	"CVE-2021-44228",
	"docker 容器逃逸",
}

// efSearchList 是要测的 hnsw.ef_search 取值。
var efSearchList = []int{40, 100, 200}

// iterations 是每个 ef_search 下每条查询的重复次数（取中位数与分位数用）。
const iterations = 20

func TestHNSWBenchmark(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		t.Skip("需要 DATABASE_URL 才能压测真实规模")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("连接数据库失败: %v", err)
	}
	defer pool.Close()

	var totalRows, embeddedRows int
	var indexBytes, columnBytes int64
	if err := pool.QueryRow(ctx,
		`SELECT (SELECT count(*) FROM vulnerabilities),
		        (SELECT count(*) FROM vulnerabilities WHERE embedding IS NOT NULL),
		        pg_relation_size('idx_vuln_embedding'),
		        (SELECT sum(pg_column_size(v.embedding))::bigint FROM vulnerabilities v WHERE v.embedding IS NOT NULL)`).
		Scan(&totalRows, &embeddedRows, &indexBytes, &columnBytes); err != nil {
		t.Fatalf("读取规模信息失败: %v", err)
	}

	client := newEmbedder(t)
	vectors := make([][]float32, 0, len(benchQueries))
	for _, q := range benchQueries {
		vecs, err := client.Embed(ctx, []string{q})
		if err != nil {
			t.Fatalf("查询向量生成失败（%q）: %v", q, err)
		}
		vectors = append(vectors, vecs[0])
	}

	fmt.Printf("\n## 规模\n\n")
	fmt.Printf("- 漏洞总数：%d，已嵌入：%d\n", totalRows, embeddedRows)
	fmt.Printf("- HNSW 索引体积：%.2f GB\n", float64(indexBytes)/(1<<30))
	fmt.Printf("- 向量列体积（估算）：%.2f GB\n", float64(columnBytes)/(1<<30))

	// 精确检索（关掉索引扫描，强制暴力计算）作为基准与召回参照。
	exactIDs := make([][]string, len(benchQueries))
	exactCost := make([]time.Duration, len(benchQueries))
	for i, vec := range vectors {
		ids, dur, err := exactSearch(ctx, pool, vec, 50)
		if err != nil {
			t.Fatalf("精确检索失败: %v", err)
		}
		exactIDs[i] = ids
		exactCost[i] = dur
	}

	fmt.Printf("\n## 延迟分布（近似检索，LIMIT 50）\n\n")
	fmt.Printf("| ef_search | P50 | P95 | P99 | 最大 | 平均 |\n")
	fmt.Printf("| --- | --- | --- | --- | --- | --- |\n")
	for _, ef := range efSearchList {
		var all []time.Duration
		for i, vec := range vectors {
			durs, err := timedSearch(ctx, pool, vec, 50, ef, iterations)
			if err != nil {
				t.Fatalf("近似检索失败: %v", err)
			}
			_ = i
			all = append(all, durs...)
		}
		fmt.Printf("| %d | %s | %s | %s | %s | %s |\n",
			ef, ms(percentile(all, 50)), ms(percentile(all, 95)), ms(percentile(all, 99)),
			ms(percentile(all, 100)), ms(mean(all)))
	}

	fmt.Printf("\n## 暴力精确检索对照（关闭索引扫描）\n\n")
	fmt.Printf("| 查询 | 耗时 |\n| --- | --- |\n")
	for i, q := range benchQueries {
		fmt.Printf("| %s | %s |\n", q, ms(exactCost[i]))
	}

	fmt.Printf("\n## 召回质量（近似结果与暴力结果的交集比例）\n\n")
	fmt.Printf("| ef_search | recall@10 | recall@50 |\n| --- | --- | --- |\n")
	for _, ef := range efSearchList {
		var r10, r50 float64
		for i, vec := range vectors {
			ids, _, err := timedSearchOnce(ctx, pool, vec, 50, ef)
			if err != nil {
				t.Fatalf("近似检索失败: %v", err)
			}
			r10 += recall(ids, exactIDs[i], 10)
			r50 += recall(ids, exactIDs[i], 50)
		}
		n := float64(len(vectors))
		fmt.Printf("| %d | %.3f | %.3f |\n", ef, r10/n, r50/n)
	}
}

// newEmbedder 按环境变量构造向量客户端。
func newEmbedder(t *testing.T) *embedding.Client {
	t.Helper()
	dim := 1024
	if raw := os.Getenv("EMBEDDING_DIM"); raw != "" {
		fmt.Sscanf(raw, "%d", &dim)
	}
	client, err := embedding.New(embedding.Config{
		BaseURL: os.Getenv("EMBEDDING_BASE_URL"),
		APIKey:  os.Getenv("EMBEDDING_API_KEY"),
		Model:   os.Getenv("EMBEDDING_MODEL"),
		Dim:     dim,
		Timeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("构造向量客户端失败: %v", err)
	}
	return client
}

// timedSearch 重复执行近似检索，返回每次耗时。
func timedSearch(ctx context.Context, pool *pgxpool.Pool, vec []float32, limit, ef, times int) ([]time.Duration, error) {
	if _, err := pool.Exec(ctx, fmt.Sprintf("SET hnsw.ef_search = %d", ef)); err != nil {
		return nil, err
	}
	durs := make([]time.Duration, 0, times)
	for i := 0; i < times; i++ {
		_, dur, err := searchOnce(ctx, pool, vec, limit)
		if err != nil {
			return nil, err
		}
		durs = append(durs, dur)
	}
	return durs, nil
}

// timedSearchOnce 执行一次近似检索并返回结果与耗时。
func timedSearchOnce(ctx context.Context, pool *pgxpool.Pool, vec []float32, limit, ef int) ([]string, time.Duration, error) {
	if _, err := pool.Exec(ctx, fmt.Sprintf("SET hnsw.ef_search = %d", ef)); err != nil {
		return nil, 0, err
	}
	return searchOnce(ctx, pool, vec, limit)
}

// searchOnce 执行一次向量近邻检索。
func searchOnce(ctx context.Context, pool *pgxpool.Pool, vec []float32, limit int) ([]string, time.Duration, error) {
	start := time.Now()
	rows, err := pool.Query(ctx,
		`SELECT id::text FROM vulnerabilities WHERE embedding IS NOT NULL
		   ORDER BY embedding <=> $1::vector LIMIT $2`,
		embedding.FormatVector(vec), limit)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, 0, err
		}
		ids = append(ids, id)
	}
	return ids, time.Since(start), rows.Err()
}

// exactSearch 关闭索引扫描，强制暴力计算，作为延迟与召回的参照。
func exactSearch(ctx context.Context, pool *pgxpool.Pool, vec []float32, limit int) ([]string, time.Duration, error) {
	if _, err := pool.Exec(ctx, "SET enable_indexscan = off"); err != nil {
		return nil, 0, err
	}
	if _, err := pool.Exec(ctx, "SET enable_bitmapscan = off"); err != nil {
		return nil, 0, err
	}
	ids, dur, err := searchOnce(ctx, pool, vec, limit)
	if _, err := pool.Exec(ctx, "RESET enable_indexscan"); err != nil {
		return nil, 0, err
	}
	if _, err := pool.Exec(ctx, "RESET enable_bitmapscan"); err != nil {
		return nil, 0, err
	}
	return ids, dur, err
}

// recall 计算两个结果列表前 k 项的交集比例。
func recall(got, want []string, k int) float64 {
	if k > len(got) {
		k = len(got)
	}
	if k == 0 {
		return 0
	}
	set := make(map[string]struct{}, len(want))
	for _, id := range want {
		set[id] = struct{}{}
	}
	hit := 0
	for _, id := range got[:k] {
		if _, ok := set[id]; ok {
			hit++
		}
	}
	return float64(hit) / float64(k)
}

func percentile(durs []time.Duration, p int) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	sorted := append([]time.Duration(nil), durs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := (p * len(sorted)) / 100
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func mean(durs []time.Duration) time.Duration {
	if len(durs) == 0 {
		return 0
	}
	var total time.Duration
	for _, d := range durs {
		total += d
	}
	return total / time.Duration(len(durs))
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}
