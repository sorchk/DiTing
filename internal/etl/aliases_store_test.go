package etl

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/store"
	"github.com/diting/diting/internal/testsupport"
)

// newAliasTestPool 建立独立的测试库（含全部迁移）。
func newAliasTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testsupport.NewTestDB(t)
	if err := store.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("执行数据库迁移失败：%v", err)
	}
	return pool
}

// TestSeedAliases_EmbeddedFile 验证内置种子文件可读，且归一口径与派生一致。
func TestSeedAliases_EmbeddedFile(t *testing.T) {
	aliases, err := SeedAliases()
	if err != nil {
		t.Fatalf("读取内置别名种子失败：%v", err)
	}
	if len(aliases) == 0 {
		t.Fatal("内置别名种子为空")
	}
	var found bool
	for _, a := range aliases {
		if a.AliasNorm == "" {
			t.Errorf("种子别名归一后为空：%+v", a)
		}
		if a.AliasNorm != domain.NormalizeAlias(a.AliasDisplay) {
			t.Errorf("种子别名未按 domain.NormalizeAlias 归一：%q", a.AliasNorm)
		}
		if a.Source != AliasSourceSeed {
			t.Errorf("种子别名 Source = %q，期望 %q", a.Source, AliasSourceSeed)
		}
		if a.AliasNorm == "nodejs" && a.Product == "node" {
			found = true
		}
	}
	if !found {
		t.Error("种子缺少 nodejs → node 的映射")
	}
}

// TestUpsertAliases_WritesAndIsIdempotent 验证别名落库与幂等。
func TestUpsertAliases_WritesAndIsIdempotent(t *testing.T) {
	pool := newAliasTestPool(t)
	ctx := context.Background()

	aliases := []Alias{
		{AliasNorm: "nginx", Vendor: "f5", Product: "nginx", AliasDisplay: "nginx", Source: AliasSourceSeed},
		{AliasNorm: "nodejs", Vendor: "nodejs", Product: "node", AliasDisplay: "Node.js", Source: AliasSourceSeed},
	}
	written, err := UpsertAliases(ctx, pool, aliases)
	if err != nil {
		t.Fatalf("写入别名失败：%v", err)
	}
	if written != 2 {
		t.Errorf("写入行数 = %d，期望 2", written)
	}

	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM product_aliases`).Scan(&count); err != nil {
		t.Fatalf("统计别名行数失败：%v", err)
	}
	if count != 2 {
		t.Errorf("别名行数 = %d，期望 2", count)
	}

	// 幂等：重复写入行数不变。
	if _, err := UpsertAliases(ctx, pool, aliases); err != nil {
		t.Fatalf("重复写入别名失败：%v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM product_aliases`).Scan(&count); err != nil {
		t.Fatalf("统计别名行数失败：%v", err)
	}
	if count != 2 {
		t.Errorf("重复写入后别名行数 = %d，期望 2", count)
	}
}

// TestUpsertAliases_SkipsIncompleteRows 验证归一后为空 / 无产品名的行不落库。
func TestUpsertAliases_SkipsIncompleteRows(t *testing.T) {
	pool := newAliasTestPool(t)
	ctx := context.Background()

	written, err := UpsertAliases(ctx, pool, []Alias{
		{AliasNorm: "", Vendor: "x", Product: "y"},
		{AliasNorm: "z", Vendor: "x", Product: ""},
	})
	if err != nil {
		t.Fatalf("写入别名失败：%v", err)
	}
	if written != 0 {
		t.Errorf("写入行数 = %d，期望 0", written)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM product_aliases`).Scan(&count); err != nil {
		t.Fatalf("统计别名行数失败：%v", err)
	}
	if count != 0 {
		t.Errorf("别名行数 = %d，期望 0", count)
	}
}

// TestDeriveAliases_MatchesStoreUnification 验证派生别名口径唯一：
// DeriveAliases 产出的行就是入库口径（不再有第二套跳过规则）。
func TestDeriveAliases_MatchesStoreUnification(t *testing.T) {
	products := []domain.AffectedProduct{
		{
			Source:         "nvd",
			Vendor:         "f5",
			Product:        "nginx",
			ProductDisplay: "nginx",
		},
		{
			Source:         "cnnvd",
			Vendor:         "WordPress",
			Product:        "wordpress",
			ProductDisplay: "WordPress",
		},
	}
	aliases := DeriveAliases(products)
	if len(aliases) != 2 {
		t.Fatalf("派生别名数 = %d，期望 2：%+v", len(aliases), aliases)
	}
	byNorm := map[string]Alias{}
	for _, a := range aliases {
		byNorm[a.AliasNorm] = a
	}
	ng, ok := byNorm["nginx"]
	if !ok {
		t.Fatalf("派生结果缺少 nginx：%+v", aliases)
	}
	if ng.Source != AliasSourceDerivedCPE {
		t.Errorf("nginx 来源 = %q，期望 %q", ng.Source, AliasSourceDerivedCPE)
	}
	wp, ok := byNorm["wordpress"]
	if !ok {
		t.Fatalf("派生结果缺少 wordpress：%+v", aliases)
	}
	if wp.Source != AliasSourceDerivedDomestic {
		t.Errorf("wordpress 来源 = %q，期望 %q", wp.Source, AliasSourceDerivedDomestic)
	}
}

// TestUpsertRecord_WritesProductNameAlias 验证入库路径派生的别名包含
// "产品名本身"这一行（旧口径会跳过它，导致别名表与检索口径不一致）。
func TestUpsertRecord_WritesProductNameAlias(t *testing.T) {
	pool := newAliasTestPool(t)
	ctx := context.Background()

	rec := domain.SourceRecord{
		Source:   "nvd",
		SourceID: "CVE-2024-0001",
		Vulnerability: domain.Vulnerability{
			PrimaryID: "CVE-2024-0001",
			Title:     "示例漏洞",
			Severity:  "high",
			Status:    "active",
		},
		Affected: []domain.AffectedProduct{{
			Source:         "nvd",
			Vendor:         "f5",
			Product:        "nginx",
			ProductDisplay: "nginx",
			RangeKind:      "semver",
			VersionStart:   "1.0",
			VersionEnd:     "1.9",
		}},
	}
	if err := upsertRecord(ctx, pool, rec); err != nil {
		t.Fatalf("写入漏洞记录失败：%v", err)
	}

	var aliasNorm, vendor, product, source string
	err := pool.QueryRow(ctx,
		`SELECT alias_norm, vendor, product, source FROM product_aliases WHERE alias_norm='nginx'`).
		Scan(&aliasNorm, &vendor, &product, &source)
	if err != nil {
		t.Fatalf("查询派生别名失败：%v", err)
	}
	if vendor != "f5" || product != "nginx" {
		t.Errorf("别名行 = (%q,%q)，期望 (f5,nginx)", vendor, product)
	}
	if source != AliasSourceDerivedCPE {
		t.Errorf("别名来源 = %q，期望 %q", source, AliasSourceDerivedCPE)
	}
}
