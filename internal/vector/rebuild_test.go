package vector

import (
	"context"
	"errors"
	"testing"

	"github.com/diting/diting/internal/testsupport"
)

func TestCurrentDimReadsMeta(t *testing.T) {
	pool := newPool(t)
	dim, err := CurrentDim(context.Background(), pool)
	if err != nil {
		t.Fatalf("CurrentDim 返回错误：%v", err)
	}
	if dim != 1024 {
		t.Errorf("迁移 0007 应记录维度 1024，实际 %d", dim)
	}
}

func TestCurrentDimMissingRecord(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DELETE FROM embedding_meta WHERE key='dim'`); err != nil {
		t.Fatalf("删除维度记录失败：%v", err)
	}
	dim, err := CurrentDim(ctx, pool)
	if err != nil {
		t.Fatalf("记录缺失时不应报错（应返回 0），实际：%v", err)
	}
	if dim != 0 {
		t.Errorf("记录缺失时应返回 0，实际 %d", dim)
	}
}

func TestSetModelWritesMeta(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	if err := SetModel(ctx, pool, "bge-m3"); err != nil {
		t.Fatalf("SetModel 返回错误：%v", err)
	}
	var got string
	if err := pool.QueryRow(ctx, `SELECT value FROM embedding_meta WHERE key='model'`).Scan(&got); err != nil {
		t.Fatalf("读取模型记录失败：%v", err)
	}
	if got != "bge-m3" {
		t.Errorf("模型记录应为 bge-m3，实际 %q", got)
	}
}

func TestRebuildReshapesColumnAndResetsQueue(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()

	// 先造出一条已嵌入的漏洞与一条已完成任务。
	vulnID := insertVuln(t, pool, "CVE-2024-8001", "已嵌入漏洞")
	enqueue(t, pool, vulnID)
	if _, err := pool.Exec(ctx, `
		UPDATE vulnerabilities SET embedding = $2::vector, embedding_model='old',
		       embedded_at = NOW()
		 WHERE id = $1::uuid`, vulnID, basisVectorLiteral(1024)); err != nil {
		t.Fatalf("写入旧向量失败：%v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE embedding_jobs SET status='done' WHERE vulnerability_id=$1::uuid`, vulnID); err != nil {
		t.Fatalf("更新任务状态失败：%v", err)
	}

	if err := Rebuild(ctx, pool, RebuildOptions{Dim: 3, Model: "m3"}); err != nil {
		t.Fatalf("Rebuild 返回错误：%v", err)
	}

	// 列类型应变成 vector(3)。
	var typ string
	// 注意：必须按当前 schema 过滤，public 里也有一张同名 vulnerabilities（真实表），
	// 不加过滤会读到真表的列类型，让测试假失败。
	if err := pool.QueryRow(ctx, `
		SELECT format_type(a.atttypid, a.atttypmod)
		  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		 WHERE c.relname='vulnerabilities' AND a.attname='embedding'
		   AND c.relnamespace = current_schema()::regnamespace`).Scan(&typ); err != nil {
		t.Fatalf("查询列类型失败：%v", err)
	}
	if typ != "vector(3)" {
		t.Errorf("重建后列类型应为 vector(3)，实际 %s", typ)
	}

	// 存量向量必须被清空（新旧维度混在一列会让余弦距离全错）。
	var embedded int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM vulnerabilities WHERE embedded_at IS NOT NULL`).Scan(&embedded); err != nil {
		t.Fatalf("统计已嵌入失败：%v", err)
	}
	if embedded != 0 {
		t.Errorf("重建后不应残留已嵌入记录，实际 %d", embedded)
	}

	// 任务队列必须重置为 pending 且 attempts 归零。
	var status string
	var attempts int
	if err := pool.QueryRow(ctx,
		`SELECT status, attempts FROM embedding_jobs WHERE vulnerability_id=$1::uuid`, vulnID).
		Scan(&status, &attempts); err != nil {
		t.Fatalf("查询任务状态失败：%v", err)
	}
	if status != "pending" || attempts != 0 {
		t.Errorf("重建后任务应为 pending/attempts=0，实际 %s/%d", status, attempts)
	}

	// 维度记录与索引都按新维度重建。
	dim, err := CurrentDim(ctx, pool)
	if err != nil {
		t.Fatalf("CurrentDim 返回错误：%v", err)
	}
	if dim != 3 {
		t.Errorf("维度记录应为 3，实际 %d", dim)
	}
	var idxDef string
	if err := pool.QueryRow(ctx, `
		SELECT indexdef FROM pg_indexes
		 WHERE indexname='idx_vuln_embedding' AND schemaname = current_schema()`).Scan(&idxDef); err != nil {
		t.Fatalf("查询索引失败：%v", err)
	}
	if idxDef == "" {
		t.Error("重建后应重新创建 idx_vuln_embedding")
	}
}

func TestRebuildRejectsInvalidDim(t *testing.T) {
	pool := newPool(t)
	if err := Rebuild(context.Background(), pool, RebuildOptions{Dim: 0}); err == nil {
		t.Fatal("维度 0 应被拒绝")
	}
}

func TestProgressReportingAfterRebuild(t *testing.T) {
	pool := newPool(t)
	ctx := context.Background()
	vulnID := insertVuln(t, pool, "CVE-2024-8002", "待回填漏洞")
	enqueue(t, pool, vulnID)

	p, err := Progress(ctx, pool)
	if err != nil {
		t.Fatalf("Progress 返回错误：%v", err)
	}
	if p.Pending != 1 || p.Ready() {
		t.Errorf("应有一条待办且未就绪，实际 %+v", p)
	}

	// 标记完成后应就绪。
	if _, err := pool.Exec(ctx, `UPDATE embedding_jobs SET status='done' WHERE vulnerability_id=$1::uuid`, vulnID); err != nil {
		t.Fatalf("更新状态失败：%v", err)
	}
	p, err = Progress(ctx, pool)
	if err != nil {
		t.Fatalf("Progress 返回错误：%v", err)
	}
	if !p.Ready() {
		t.Errorf("队列清空后应就绪，实际 %+v", p)
	}
}

func TestRebuildRequiresPool(t *testing.T) {
	if err := Rebuild(context.Background(), nil, RebuildOptions{Dim: 8}); err == nil {
		t.Fatal("未配置连接池时应报错")
	}
	if _, err := CurrentDim(context.Background(), nil); err == nil {
		t.Fatal("未配置连接池时 CurrentDim 应报错")
	}
	var _ = errors.Is
	var _ = testsupport.NewTestDB
}
