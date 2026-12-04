package etl

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/diting/diting/internal/domain"
	"github.com/jackc/pgx/v5/pgxpool"
)

// seedFS 内嵌人工维护的别名种子文件，保证二进制不依赖外部文件。
//
//go:embed seed/aliases.json
var seedFS embed.FS

// SeedAliasPath 是内嵌种子文件在 seedFS 中的路径。
const SeedAliasPath = "seed/aliases.json"

// 别名来源标识（对应数据库 product_aliases.source 列的取值集合）。
const (
	// AliasSourceSeed 人工种子文件中的映射。
	AliasSourceSeed = "seed"
	// AliasSourceCurated 人工整理（维护）中的映射。
	AliasSourceCurated = "curated"
	// AliasSourceDerivedCPE 由 CPE 口径派生的别名。
	AliasSourceDerivedCPE = "derived_cpe"
	// AliasSourceDerivedDomestic 由国内源（cnnvd/cnvd）派生的别名。
	AliasSourceDerivedDomestic = "derived_domestic"
)

// Alias 是一条产品别名映射，对应数据库 product_aliases 表的一行。
//
// 归一化口径唯一：AliasNorm 一律由 domain.NormalizeAlias 得到，
// Vendor / Product 一律由 domain.NormalizeVendor / domain.NormalizeProduct 得到。
// 本包不另写一套归一实现——两套口径会让 product_aliases.alias_norm
// 唯一键与实际落库值不一致。
type Alias struct {
	// AliasNorm 归一化别名（lower + 去空白与分隔符，保留 '+' 与 '#'），
	// 是唯一键 (alias_norm, vendor, product) 的一部分。
	AliasNorm string
	// Vendor 归一化厂商名（小写）。
	Vendor string
	// Product 归一化产品名（小写）。
	Product string
	// AliasDisplay 原始展示名（保留来源原文写法）。
	AliasDisplay string
	// Source 来源标识：seed / curated / derived_cpe / derived_domestic。
	Source string
}

// DeriveAliases 从漏洞的受影响产品列表派生产品别名行。
//
// 派生规则：
//   - 别名取原文展示名（ProductDisplay），展示名为空时回退到产品名；
//   - 别名归一统一调用 domain.NormalizeAlias；归一后为空串（原文只有空白
//     或纯符号）的别名直接跳过，不产生 Alias 行；
//   - 厂商与产品分别走 domain.NormalizeVendor / domain.NormalizeProduct；
//   - 来源标识：国内源（cnnvd/cnvd）记录标记为 derived_domestic，
//     其余（CPE 口径）记录标记为 derived_cpe；
//   - 同一 (alias_norm, vendor, product) 只保留一条。
func DeriveAliases(products []domain.AffectedProduct) []Alias {
	out := make([]Alias, 0, len(products))
	seen := make(map[string]bool, len(products))
	for _, p := range products {
		display := strings.TrimSpace(p.ProductDisplay)
		if display == "" {
			display = strings.TrimSpace(p.Product)
		}
		aliasNorm := domain.NormalizeAlias(display)
		if aliasNorm == "" {
			// 归一后为空：该别名不可用（原文只有空白或符号），跳过。
			continue
		}
		product := domain.NormalizeProduct(p.Product)
		if product == "" {
			// 没有产品名的别名无法参与检索映射，跳过。
			continue
		}
		vendor := domain.NormalizeVendor(p.Vendor)
		source := AliasSourceDerivedCPE
		if domain.IsDomesticSource(p.Source) {
			source = AliasSourceDerivedDomestic
		}
		key := aliasNorm + "\x00" + vendor + "\x00" + product
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Alias{
			AliasNorm:    aliasNorm,
			Vendor:       vendor,
			Product:      product,
			AliasDisplay: display,
			Source:       source,
		})
	}
	return out
}

// seedAliasRow 是种子文件 JSON 数组的元素结构。
//
// 字段名保持种子文件约定的 alias / vendor / product，
// 由 LoadSeedAliases 映射到 Alias 结构并做归一。
type seedAliasRow struct {
	// Alias 别名原文（同时作为展示名）。
	Alias string `json:"alias"`
	// Vendor 厂商原文。
	Vendor string `json:"vendor"`
	// Product 产品原文。
	Product string `json:"product"`
}

// LoadSeedAliases 从 fsys 的 path 路径读取人工种子别名文件。
//
// 文件格式为 JSON 数组，元素字段为 alias / vendor / product。
// 归一口径与派生别名完全一致：AliasNorm 走 domain.NormalizeAlias，
// Vendor / Product 分别走 domain.NormalizeVendor / domain.NormalizeProduct；
// 归一后为空的别名跳过，Source 固定为 seed。
func LoadSeedAliases(fsys fs.FS, path string) ([]Alias, error) {
	if fsys == nil {
		return nil, errors.New("读取别名种子失败：文件系统为空")
	}
	data, err := fs.ReadFile(fsys, path)
	if err != nil {
		return nil, fmt.Errorf("读取别名种子文件失败（%s）：%w", path, err)
	}
	var rows []seedAliasRow
	if err := json.Unmarshal(data, &rows); err != nil {
		return nil, fmt.Errorf("解析别名种子文件失败（%s）：%w", path, err)
	}
	out := make([]Alias, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		aliasNorm := domain.NormalizeAlias(r.Alias)
		if aliasNorm == "" {
			// 归一后为空：该别名不可用，跳过。
			continue
		}
		product := domain.NormalizeProduct(r.Product)
		if product == "" {
			// 没有产品名的别名无法参与检索映射，跳过。
			continue
		}
		vendor := domain.NormalizeVendor(r.Vendor)
		key := aliasNorm + "\x00" + vendor + "\x00" + product
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, Alias{
			AliasNorm:    aliasNorm,
			Vendor:       vendor,
			Product:      product,
			AliasDisplay: strings.TrimSpace(r.Alias),
			Source:       AliasSourceSeed,
		})
	}
	return out, nil
}

// SeedAliases 读取内嵌的人工种子别名文件。
//
// 这是二进制内置的默认种子（`diting seed aliases` 的数据来源）；
// 若要读取外部文件，用 LoadSeedAliases(fsys, path)。
func SeedAliases() ([]Alias, error) {
	return LoadSeedAliases(seedFS, SeedAliasPath)
}

// UpsertAliases 把别名写入 product_aliases 表。
//
// 幂等：按 (alias_norm, vendor, product) 唯一键冲突时只补齐展示名。
// 返回实际写入的行数。
func UpsertAliases(ctx context.Context, pool *pgxpool.Pool, aliases []Alias) (int, error) {
	if pool == nil {
		return 0, errors.New("写入别名失败：数据库连接池为空")
	}
	if len(aliases) == 0 {
		return 0, nil
	}
	const q = `
		INSERT INTO product_aliases (alias_norm, vendor, product, alias_display, source)
		VALUES ($1,$2,$3,$4,$5)
		ON CONFLICT (alias_norm, vendor, product) DO UPDATE SET
			alias_display = COALESCE(NULLIF(EXCLUDED.alias_display, ''), product_aliases.alias_display)`
	written := 0
	for _, a := range aliases {
		if a.AliasNorm == "" || a.Product == "" {
			// 归一后为空 / 没有产品名：不可用的别名行，跳过。
			continue
		}
		if _, err := pool.Exec(ctx, q,
			a.AliasNorm,
			a.Vendor,
			a.Product,
			nullIfEmpty(a.AliasDisplay),
			a.Source,
		); err != nil {
			return written, fmt.Errorf("写入别名失败（%s/%s）：%w", a.AliasNorm, a.Product, err)
		}
		written++
	}
	return written, nil
}
