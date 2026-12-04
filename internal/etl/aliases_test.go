package etl

import (
	"os"
	"testing"
	"testing/fstest"

	"github.com/diting/diting/internal/domain"
)

// TestNormalizeAlias_DelegatesToDomain 断言 etl 侧产出的别名归一结果
// 与 domain.NormalizeAlias 完全一致（etl 不得另写一套归一口径）。
func TestNormalizeAlias_DelegatesToDomain(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"点号写法", "Node.js"},
		{"空格写法", "Open SSL"},
		{"首尾空白", "  Django  "},
		{"保留加号", "C++"},
		{"保留井号", "C#"},
		{"纯符号回落空串", "***"},
		{"纯空白回落空串", "   "},
		{"空串", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := domain.NormalizeAlias(tc.in)
			got := derivedAliasNorms(t, tc.in)
			if got != want {
				t.Fatalf("etl 侧归一结果 = %q，期望与 domain.NormalizeAlias(%q) = %q 一致",
					got, tc.in, want)
			}
		})
	}
}

// derivedAliasNorms 用一条受影响产品跑一遍派生流程，返回归一后的别名；
// 归一后为空（该别名被跳过）时返回空串。
func derivedAliasNorms(t *testing.T, display string) string {
	t.Helper()
	aliases := DeriveAliases([]domain.AffectedProduct{{
		Source:         "nvd",
		Vendor:         "vendor",
		Product:        display,
		ProductDisplay: display,
	}})
	if len(aliases) == 0 {
		return ""
	}
	if len(aliases) != 1 {
		t.Fatalf("期望至多 1 条别名，实际 %d 条", len(aliases))
	}
	return aliases[0].AliasNorm
}

// TestDeriveAliases_FromProducts 断言派生别名行的字段与来源标识。
func TestDeriveAliases_FromProducts(t *testing.T) {
	aliases := DeriveAliases([]domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", ProductDisplay: "nginx"},
		{Source: "cnnvd", Vendor: "WordPress", Product: "WordPress", ProductDisplay: "WordPress"},
	})
	if len(aliases) != 2 {
		t.Fatalf("期望 2 条别名，实际 %d 条：%+v", len(aliases), aliases)
	}

	cpe := aliases[0]
	if cpe.AliasNorm != "nginx" {
		t.Errorf("AliasNorm = %q，期望 %q", cpe.AliasNorm, "nginx")
	}
	if cpe.Vendor != "f5" || cpe.Product != "nginx" {
		t.Errorf("Vendor/Product = %q/%q，期望 f5/nginx", cpe.Vendor, cpe.Product)
	}
	if cpe.AliasDisplay != "nginx" {
		t.Errorf("AliasDisplay = %q，期望 %q", cpe.AliasDisplay, "nginx")
	}
	if cpe.Source != "derived_cpe" {
		t.Errorf("Source = %q，期望 %q", cpe.Source, "derived_cpe")
	}

	domestic := aliases[1]
	if domestic.AliasNorm != "wordpress" {
		t.Errorf("AliasNorm = %q，期望 %q", domestic.AliasNorm, "wordpress")
	}
	if domestic.Source != "derived_domestic" {
		t.Errorf("Source = %q，期望 %q", domestic.Source, "derived_domestic")
	}
}

// TestDeriveAliases_SkipsEmptyAfterNormalize 断言归一后为空的别名不产生 Alias 行。
func TestDeriveAliases_SkipsEmptyAfterNormalize(t *testing.T) {
	cases := []struct {
		name string
		p    domain.AffectedProduct
	}{
		{"纯符号展示名", domain.AffectedProduct{Source: "nvd", Vendor: "v", Product: "nginx", ProductDisplay: "***"}},
		{"纯符号展示名且产品名为空", domain.AffectedProduct{Source: "nvd", Vendor: "v", Product: "", ProductDisplay: "***"}},
		{"空展示名且产品名为空", domain.AffectedProduct{Source: "nvd", Vendor: "v", Product: "", ProductDisplay: ""}},
		{"纯符号产品名", domain.AffectedProduct{Source: "nvd", Vendor: "v", Product: "$$$", ProductDisplay: ""}},
		{"空白产品名", domain.AffectedProduct{Source: "nvd", Vendor: "v", Product: "   ", ProductDisplay: ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			aliases := DeriveAliases([]domain.AffectedProduct{tc.p})
			if len(aliases) != 0 {
				t.Fatalf("期望 0 条别名，实际 %d 条：%+v", len(aliases), aliases)
			}
		})
	}

	// 对照组：归一后非空的输入仍然产生一行。
	ok := DeriveAliases([]domain.AffectedProduct{
		{Source: "nvd", Vendor: "v", Product: "nginx", ProductDisplay: "nginx"},
	})
	if len(ok) != 1 {
		t.Fatalf("对照组期望 1 条别名，实际 %d 条", len(ok))
	}

	// 对照组：展示名为空白时回退到产品名。
	fallback := DeriveAliases([]domain.AffectedProduct{
		{Source: "nvd", Vendor: "v", Product: "nginx", ProductDisplay: "   "},
	})
	if len(fallback) != 1 || fallback[0].AliasNorm != "nginx" {
		t.Fatalf("展示名空白时应回退到产品名，实际 %+v", fallback)
	}
}

// TestLoadSeedAliases 断言人工种子文件可被读取，且映射与归一结果正确。
func TestLoadSeedAliases(t *testing.T) {
	aliases, err := LoadSeedAliases(os.DirFS("."), "seed/aliases.json")
	if err != nil {
		t.Fatalf("读取种子文件失败：%v", err)
	}
	if len(aliases) < 17 {
		t.Fatalf("期望至少 17 条种子别名，实际 %d 条", len(aliases))
	}

	byKey := map[string]Alias{}
	for _, a := range aliases {
		if a.AliasNorm == "" {
			t.Fatalf("种子中存在归一后为空的别名：%+v", a)
		}
		if a.Source != "seed" {
			t.Errorf("种子别名 Source = %q，期望 seed", a.Source)
		}
		if a.AliasNorm != domain.NormalizeAlias(a.AliasNorm) {
			t.Errorf("种子别名未归一：AliasNorm = %q", a.AliasNorm)
		}
		if a.Vendor != domain.NormalizeVendor(a.Vendor) {
			t.Errorf("种子别名 vendor 未归一：%q", a.Vendor)
		}
		if a.Product != domain.NormalizeProduct(a.Product) {
			t.Errorf("种子别名 product 未归一：%q", a.Product)
		}
		byKey[a.AliasNorm+"|"+a.Vendor+"|"+a.Product] = a
	}

	// 计划要求的核心映射。
	mustHave := []Alias{
		{AliasNorm: "nodejs", Vendor: "nodejs", Product: "node", AliasDisplay: "nodejs", Source: "seed"},
		{AliasNorm: "nginx", Vendor: "f5", Product: "nginx", AliasDisplay: "nginx", Source: "seed"},
		{AliasNorm: "apache", Vendor: "apache", Product: "httpd", AliasDisplay: "apache", Source: "seed"},
		{AliasNorm: "springboot", Vendor: "vmware", Product: "spring_boot", AliasDisplay: "springboot", Source: "seed"},
	}
	for _, want := range mustHave {
		got, ok := byKey[want.AliasNorm+"|"+want.Vendor+"|"+want.Product]
		if !ok {
			t.Errorf("种子缺少映射 %+v", want)
			continue
		}
		if got != want {
			t.Errorf("种子映射 = %+v，期望 %+v", got, want)
		}
	}

	// 种子文件含大小写/空格混排时，vendor/product 必须被归一。
	mixed, ok := byKey["apachehttpserver|asf|http server"]
	if !ok {
		t.Fatalf("种子缺少归一后的混合写法映射 apachehttpserver|asf|http server，实际集合：%+v", aliases)
	}
	if mixed.AliasDisplay != "Apache HTTP Server" {
		t.Errorf("AliasDisplay = %q，期望保留原始展示名 Apache HTTP Server", mixed.AliasDisplay)
	}
}

// TestLoadSeedAliases_Errors 断言种子文件缺失或格式非法时返回错误。
func TestLoadSeedAliases_Errors(t *testing.T) {
	if _, err := LoadSeedAliases(os.DirFS("."), "seed/does-not-exist.json"); err == nil {
		t.Fatal("种子文件缺失时期望返回错误")
	}

	bad := fstest.MapFS{
		"bad.json": &fstest.MapFile{Data: []byte(`{"alias":"x"}`)},
	}
	if _, err := LoadSeedAliases(bad, "bad.json"); err == nil {
		t.Fatal("种子文件格式非法时期望返回错误")
	}

	empty := fstest.MapFS{
		"empty.json": &fstest.MapFile{Data: []byte(`[{"alias":"***","vendor":"v","product":"p"}]`)},
	}
	got, err := LoadSeedAliases(empty, "empty.json")
	if err != nil {
		t.Fatalf("读取合法种子失败：%v", err)
	}
	if len(got) != 0 {
		t.Fatalf("归一后为空的别名应被跳过，实际 %+v", got)
	}
}

// TestDeriveAliases_Dedup 断言同一映射不会重复产出。
func TestDeriveAliases_Dedup(t *testing.T) {
	aliases := DeriveAliases([]domain.AffectedProduct{
		{Source: "nvd", Vendor: "f5", Product: "nginx", ProductDisplay: "nginx"},
		{Source: "cvelistv5", Vendor: "F5", Product: "NGINX", ProductDisplay: "NGINX"},
	})
	if len(aliases) != 1 {
		t.Fatalf("期望去重后 1 条别名，实际 %d 条：%+v", len(aliases), aliases)
	}
	if aliases[0].Vendor != "f5" || aliases[0].Product != "nginx" {
		t.Errorf("去重后的别名 = %+v，期望 vendor=f5 product=nginx", aliases[0])
	}
}
