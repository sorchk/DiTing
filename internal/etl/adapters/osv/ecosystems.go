package osv

import "strings"

// DefaultEcosystems 是默认同步的生态集合。
//
// 设计文档 D11：首次导入为全量历史，OSV 只接主流生态
// （npm / PyPI / Go / Maven / Debian / Alpine）。
//
// 配置侧（ETL_OSV_ECOSYSTEMS）统一用小写名；真实目录名由 resolveEcosystem 解析。
var DefaultEcosystems = []string{"npm", "pypi", "go", "maven", "debian", "alpine"}

// bucketDirs 是 OSV 生态在 GCS 桶里的顶层目录名。
//
// 坑（控制器 2026-12-05 实测枚举 GCS 桶顶层前缀）：
// 桶里的目录名**首字母大写**（Alpine / Debian / Go / Maven / PyPI …），
// 只有 npm、crates.io、opam、openEuler、openSUSE 是全小写。
// 直接把配置里的小写生态名拼进 URL 会 404 —— 六个生态里只有 npm 命中得了，
// 而这种失败会被"单生态失败就跳过"的容错逻辑吞掉，看起来同步成功了。
//
// 这里维护一份对照表，按大小写不敏感匹配解析出真实目录名。
var bucketDirs = []string{
	"AlmaLinux",
	"Alpaquita",
	"Alpine",
	"Android",
	"Azure Linux",
	"BellSoft Hardened Containers",
	"Bitnami",
	"CRAN",
	"Chainguard",
	"CleanStart",
	"DWF",
	"Debian",
	"Docker Hardened Images",
	"Echo",
	"GHC",
	"GIT",
	"GSD",
	"GitHub Actions",
	"Go",
	"Hackage",
	"Hex",
	"JavaScript",
	"Julia",
	"Linux",
	"Mageia",
	"Maven",
	"MinimOS",
	"NuGet",
	"OSS-Fuzz",
	"Packagist",
	"Pub",
	"PyPI",
	"Red Hat",
	"Red Hat Lightwell",
	"Rocky Linux",
	"Root",
	"RubyGems",
	"SUSE",
	"SwiftURL",
	"TuxCare",
	"UVI",
	"Ubuntu",
	"VSCode",
	"Wolfi",
	"crates.io",
	"npm",
	"opam",
	"openEuler",
	"openSUSE",
}

// resolveEcosystem 把配置里的生态名解析成桶里的目录名。
//
// 匹配规则：先按大小写不敏感查表（"pypi" → "PyPI"、"debian" → "Debian"）；
// 查不到就原样返回（known=false），让请求真的发出去 ——
// 这样 404 能给出"生态包不存在"的准确报错，而不是拿猜出来的目录名去试。
func resolveEcosystem(name string) (dir string, known bool) {
	n := strings.TrimSpace(name)
	if n == "" {
		return "", false
	}
	for _, d := range bucketDirs {
		if strings.EqualFold(d, n) {
			return d, true
		}
	}
	return n, false
}

// NormalizeEcosystemList 把配置里的生态列表归一成基础生态名（小写、去重）。
//
// 配置侧写什么大小写都能认：ETL_OSV_ECOSYSTEMS="PyPI,Debian" 与
// "pypi,debian" 等价。
func NormalizeEcosystemList(ecos []string) []string {
	if len(ecos) == 0 {
		return nil
	}
	out := make([]string, 0, len(ecos))
	seen := map[string]bool{}
	for _, e := range ecos {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		base := BaseEcosystem(e)
		if base == "" || seen[base] {
			continue
		}
		seen[base] = true
		out = append(out, base)
	}
	return out
}

// BaseEcosystem 把 OSV 的 ecosystem 串归一成基础生态名。
//
// OSV 的 package.ecosystem 有三种形态（实测 2026-12-05）：
//   - 语言生态：npm / PyPI / Go / Maven / NuGet / Hex / crates.io / Pub …
//   - 发行版生态带版本后缀：Alpine:v3.14 / Debian:13 / Ubuntu:22.04
//   - 纯发行版名：Linux / Red Hat / SUSE
//
// 落库的 ecosystem 统一取**基础生态名**（小写），发行版后缀只用于
// 区分同一生态下的不同分支：
//
//	Alpine:v3.14 → alpine
//	Debian:13    → debian
//	PyPI         → pypi
//	crates.io    → crates.io
//
// 为什么要归一：唯一键 (vulnerability_id, source, vendor, ecosystem,
// product, version_range_raw) 里的 ecosystem 用基础名，
// 才能让同一漏洞在不同生态包里指向同一条产品行。
func BaseEcosystem(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// 去掉发行版版本后缀（Alpine:v3.14 → Alpine）。
	if i := strings.Index(s, ":"); i > 0 {
		s = s[:i]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return s
}
