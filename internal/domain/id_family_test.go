package domain

import "testing"

// TestGlobalIDFamily 覆盖"规范 ID 所属家族"的判定口径。
//
// 家族判定是入库层回落逻辑的基础：
//   - 属于全局唯一家族（CVE/CNNVD/CNVD/GHSA/OSV/AVD）的编号，
//     在所有来源之间都指向同一个漏洞，可以直接用作库内规范 ID；
//   - 不属于任何家族的编号（纯数字、短编号等）是**源内局部编号**，
//     只在来源内部有意义，跨源同名不得当成同一个漏洞。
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
		{name: "纯数字短编号是源内局部编号", id: "12345", want: ""},
		{name: "带前缀的纯数字是源内局部编号", id: "SRC-2024-12345", want: ""},
		{name: "空串", id: "", want: ""},
		{name: "纯空白", id: "   ", want: ""},
		{name: "未知前缀", id: "FOO-2024-1", want: ""},
		{name: "首尾空白不影响判定", id: "  CVE-2024-9001  ", want: "CVE"},
		{name: "仅前缀没有编号体也算家族", id: "CVE-", want: "CVE"},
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
