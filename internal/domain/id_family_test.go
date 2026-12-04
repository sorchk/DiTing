package domain

import (
	"slices"
	"strings"
	"testing"
)

// TestGlobalIDFamily 覆盖"规范 ID 所属家族"的判定口径。
//
// 家族判定是入库层回落逻辑的基础：
//   - 属于全局唯一家族（CVE/CNNVD/CNVD/GHSA/OSV/AVD 以及生态级 advisory
//     编号家族 GO/PYSEC/RUSTSEC/…）的编号，在所有来源之间都指向同一个漏洞，
//     可以直接用作库内规范 ID；
//   - 不属于任何家族的编号（纯数字、短编号等）是**源内局部编号**，
//     只在来源内部有意义，跨源同名不得当成同一个漏洞。
//
// 判定规则：前缀不区分大小写 + 前缀后必须有非空编号体。
func TestGlobalIDFamily(t *testing.T) {
	cases := []struct {
		name string
		id   string
		want string
	}{
		{name: "CVE 家族", id: "CVE-2024-9001", want: "CVE"},
		{name: "CVE 家族小写前缀", id: "cve-2024-9001", want: "CVE"},
		{name: "CNNVD 家族", id: "CNNVD-2024-1111", want: "CNNVD"},
		{name: "CNNVD 家族小写前缀", id: "cnnvd-2024-1111", want: "CNNVD"},
		{name: "CNVD 家族", id: "CNVD-2024-002", want: "CNVD"},
		{name: "CNVD 家族小写前缀", id: "cnvd-2024-002", want: "CNVD"},
		{name: "GHSA 家族", id: "GHSA-jfj8-2c5p-hpjv", want: "GHSA"},
		{name: "OSV 家族", id: "OSV-2024-5555", want: "OSV"},
		{name: "AVD 家族", id: "AVD-2024-1", want: "AVD"},

		// Minor-3-1：生态级 advisory 编号同样是全局唯一编号，
		// 必须能识别成全局家族，否则同一条 advisory 会因加了源命名空间而漏合并。
		{name: "Go 家族", id: "GO-2021-0001", want: "GO"},
		{name: "PyPI 家族", id: "PYSEC-2021-1", want: "PYSEC"},
		{name: "RustSec 家族", id: "RUSTSEC-2021-0001", want: "RUSTSEC"},
		{name: "RustSec 短编号家族", id: "RSEC-2021-0001", want: "RSEC"},
		{name: "MELT 家族", id: "MELT-2021-0001", want: "MELT"},
		{name: "Debian 家族", id: "DSA-5000-1", want: "DSA"},
		{name: "Alpine 家族", id: "ALSA-2021-0001", want: "ALSA"},
		{name: "Ubuntu 家族", id: "USN-5000-1", want: "USN"},
		{name: "Oracle Linux 家族", id: "ELSA-2021-0001", want: "ELSA"},
		{name: "Red Hat 家族", id: "RHSA-2021:0001", want: "RHSA"},
		{name: "SUSE 家族", id: "SUSE-SU-2021:0001-1", want: "SUSE"},
		{name: "openSUSE 家族", id: "openSUSE-SU-2021:0001-1", want: "openSUSE"},

		// 大小写变体：前缀不区分大小写。
		{name: "Go 家族小写前缀", id: "go-2021-0001", want: "GO"},
		{name: "PyPI 家族混合大小写前缀", id: "PySeC-2021-1", want: "PYSEC"},
		{name: "RustSec 家族混合大小写前缀", id: "RustSec-2021-0001", want: "RUSTSEC"},
		{name: "Debian 家族小写前缀", id: "dsa-5000-1", want: "DSA"},
		{name: "Ubuntu 家族小写前缀", id: "usn-5000-1", want: "USN"},
		{name: "SUSE 家族小写前缀", id: "suse-su-2021:0001-1", want: "SUSE"},

		// Minor-3-3：前缀后必须有非空编号体，退化形态按源内局部编号处理。
		{name: "CVE 退化编号", id: "CVE-", want: ""},
		{name: "CVE 退化编号小写", id: "cve-", want: ""},
		{name: "Go 退化编号", id: "GO-", want: ""},
		{name: "GHSA 退化编号", id: "GHSA-", want: ""},
		{name: "前缀后只有空白算退化", id: "CVE-   ", want: ""},

		{name: "纯数字短编号是源内局部编号", id: "12345", want: ""},
		{name: "带前缀的纯数字是源内局部编号", id: "SRC-2024-12345", want: ""},
		{name: "空串", id: "", want: ""},
		{name: "纯空白", id: "   ", want: ""},
		{name: "未知前缀", id: "FOO-2024-1", want: ""},
		{name: "包名形态不是漏洞编号", id: "npm:lodash", want: ""},
		{name: "包名形态不是漏洞编号(PyPI)", id: "pypi:Django", want: ""},
		{name: "首尾空白不影响判定", id: "  CVE-2024-9001  ", want: "CVE"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := GlobalIDFamily(tc.id); got != tc.want {
				t.Fatalf("GlobalIDFamily(%q) = %q，期望 %q", tc.id, got, tc.want)
			}
		})
	}
}

// TestGlobalIDFamily_NotAffectedByNormalize 确认家族判定对大小写前缀不敏感，
// 且不改变编号主体（编号主体是大小写敏感的不透明标识）。
func TestGlobalIDFamily_NotAffectedByNormalize(t *testing.T) {
	// 大小写不同的前缀归到同一家族。
	if got := GlobalIDFamily("GhSa-jfj8-2c5p-hpjv"); got != "GHSA" {
		t.Fatalf("GlobalIDFamily(%q) = %q，期望 GHSA", "GhSa-jfj8-2c5p-hpjv", got)
	}
	// 编号主体保持原样：归一化只动前缀，不动主体。
	if got := NormalizePrimaryID("ghsa-ABC-def"); got != "ghsa-ABC-def" {
		t.Fatalf("NormalizePrimaryID(%q) = %q，期望保持原样", "ghsa-ABC-def", got)
	}
}

// TestGlobalIDFamilies_RegistryCoversEcosystemPrefixes 锁定家族注册表内容：
// 新增生态前缀时必须同时补进注册表，否则同一条 advisory 会被加源命名空间
// 从而漏合并（Minor-3-1 的根因）。
func TestGlobalIDFamilies_RegistryCoversEcosystemPrefixes(t *testing.T) {
	want := map[string]string{
		"CVE-":      FamilyCVE,
		"CNNVD-":    FamilyCNNVD,
		"CNVD-":     FamilyCNVD,
		"GHSA-":     FamilyGHSA,
		"OSV-":      FamilyOSV,
		"AVD-":      FamilyAVD,
		"GO-":       FamilyGO,
		"PYSEC-":    FamilyPYSEC,
		"RUSTSEC-":  FamilyRUSTSEC,
		"RSEC-":     FamilyRSEC,
		"MELT-":     FamilyMELT,
		"DSA-":      FamilyDSA,
		"ALSA-":     FamilyALSA,
		"USN-":      FamilyUSN,
		"ELSA-":     FamilyELSA,
		"RHSA-":     FamilyRHSA,
		"SUSE-SU-":  FamilySUSE,
		"openSUSE-": FamilyOPENSUSE,
	}

	got := map[string]string{}
	for _, f := range globalIDFamilies {
		got[f.prefix] = f.family
	}

	for prefix, family := range want {
		gotFamily, ok := got[prefix]
		if !ok {
			t.Errorf("家族注册表缺少前缀 %q（家族 %q）", prefix, family)
			continue
		}
		if gotFamily != family {
			t.Errorf("前缀 %q 的家族 = %q，期望 %q", prefix, gotFamily, family)
		}
	}
}

// TestGlobalIDFamilies_NoPackageCoordinates 确认注册表里没有包名形态。
// npm:/pypi: 这类是包坐标而不是漏洞编号，收进来会把同包不同版本
// 误当成同一个漏洞。
func TestGlobalIDFamilies_NoPackageCoordinates(t *testing.T) {
	for _, f := range globalIDFamilies {
		for _, bad := range []string{"npm:", "pypi:", "golang:", "crates.io:"} {
			if f.prefix == bad {
				t.Errorf("家族注册表不应收录包名形态 %q", bad)
			}
		}
	}
}

// TestGlobalIDFamilies_PrefixOrderLongestFirst 确认注册表按"长前缀在前"排列，
// 避免将来新增更短的前缀时抢先命中；同时确认没有两个前缀互为前缀
// （否则更短的那个会遮蔽更长的那个，家族判定会走错分支）。
func TestGlobalIDFamilies_PrefixOrderLongestFirst(t *testing.T) {
	for i := 1; i < len(globalIDFamilies); i++ {
		prev := globalIDFamilies[i-1].prefix
		cur := globalIDFamilies[i].prefix
		if len(prev) < len(cur) {
			t.Errorf("家族注册表顺序应为长前缀在前：%q 排在 %q 之前", prev, cur)
		}
	}
	for i := range globalIDFamilies {
		for j := range globalIDFamilies {
			if i == j {
				continue
			}
			a, b := globalIDFamilies[i].prefix, globalIDFamilies[j].prefix
			if len(a) < len(b) && strings.HasPrefix(b, a) {
				t.Errorf("前缀 %q 是 %q 的前缀，会遮蔽后者", a, b)
			}
		}
	}
}

// TestControlledSources 受控来源集合是命名空间形态（"<来源>:<编号>"）里
// 来源名的唯一合法取值来源。
func TestControlledSources(t *testing.T) {
	got := ControlledSources()
	for _, want := range []string{"avd", "cnnvd", "cnvd", "cvelistv5", "nvd", "osv"} {
		if !slices.Contains(got, want) {
			t.Errorf("ControlledSources() 缺少 %q，实际 %v", want, got)
		}
	}
	if !slices.IsSorted(got) {
		t.Errorf("ControlledSources() 应升序返回，实际 %v", got)
	}
	// 未受控的来源名不得出现在集合里。
	for _, bad := range []string{"github", "unknown", "source"} {
		if slices.Contains(got, bad) {
			t.Errorf("ControlledSources() 不应包含 %q", bad)
		}
	}
}
