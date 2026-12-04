package domain

import "testing"

func TestChoosePrimaryID_Priority(t *testing.T) {
	cases := []struct {
		name       string
		candidates []string
		want       string
	}{
		{"CVE 优先于其它源", []string{"GHSA-xxxx", "CVE-2024-1234"}, "CVE-2024-1234"},
		{"CVE 优先于国内源", []string{"CNNVD-2024-001", "CVE-2024-1234"}, "CVE-2024-1234"},
		{"国内源优先于其它源", []string{"GHSA-xxxx", "CNNVD-2024-001"}, "CNNVD-2024-001"},
		{"CNNVD 优先于 CNVD", []string{"CNNVD-2024-001", "CNVD-2024-002"}, "CNNVD-2024-001"},
		{"CNNVD 优先于 CNVD 与顺序无关", []string{"CNVD-2024-002", "CNNVD-2024-001"}, "CNNVD-2024-001"},
		{"只有 CNVD", []string{"CNVD-2024-002"}, "CNVD-2024-002"},
		{"源自身 ID 按出现顺序", []string{"OSV-2024-1"}, "OSV-2024-1"},
		{"源自身 ID 取第一个非空", []string{"AVD-2024-9", "OSV-2024-1"}, "AVD-2024-9"},
		{"大小写不敏感的 CVE 前缀归一为大写", []string{"ghsa-x", "cve-2024-1234"}, "CVE-2024-1234"},
		{"去除首尾空白", []string{"  CVE-2024-1234  "}, "CVE-2024-1234"},
		{"国内源编号归一为大写", []string{" cnnvd-2024-0002 "}, "CNNVD-2024-0002"},
		{"CNVD 编号归一为大写", []string{"cnvd-2024-0003"}, "CNVD-2024-0003"},
		{"GHSA 保持原样", []string{"GHSA-xxxx-yyyy-zzzz"}, "GHSA-xxxx-yyyy-zzzz"},
		{"OSV 保持原样", []string{"osv-2024-1"}, "osv-2024-1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ChoosePrimaryID(tc.candidates); got != tc.want {
				t.Fatalf("ChoosePrimaryID(%q) = %q, 期望 %q", tc.candidates, got, tc.want)
			}
		})
	}
}

func TestChoosePrimaryID_Empty(t *testing.T) {
	cases := []struct {
		name       string
		candidates []string
	}{
		{"空切片", []string{}},
		{"nil 切片", nil},
		{"单个空串", []string{""}},
		{"空白串", []string{"   "}},
		{"空串与空白串混合", []string{"", "  ", "\t"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ChoosePrimaryID(tc.candidates); got != "" {
				t.Fatalf("ChoosePrimaryID(%q) = %q, 期望空串", tc.candidates, got)
			}
		})
	}
}

func TestChoosePrimaryID_SkipsEmptyBeforeReal(t *testing.T) {
	got := ChoosePrimaryID([]string{"", "   ", "GHSA-aaaa-bbbb"})
	if got != "GHSA-aaaa-bbbb" {
		t.Fatalf("期望跳过空候选后取 GHSA-aaaa-bbbb, 实际 %q", got)
	}
}

func TestDefaultSourcePriority(t *testing.T) {
	cases := []struct {
		source string
		want   int
	}{
		{"cvelistv5", 50},
		{"nvd", 40},
		{"cnnvd", 30},
		{"cnvd", 30},
		{"osv", 20},
		{"avd", 10},
		{"unknown", 0},
		{"  NVD  ", 40},
	}
	for _, tc := range cases {
		if got := DefaultSourcePriority(tc.source); got != tc.want {
			t.Fatalf("DefaultSourcePriority(%q) = %d, 期望 %d", tc.source, got, tc.want)
		}
	}
	if DefaultSourcePriority("cvelistv5") <= DefaultSourcePriority("nvd") {
		t.Fatal("cvelistv5 的优先级应高于 nvd")
	}
}

func TestIsDomesticSource(t *testing.T) {
	for _, s := range []string{"cnnvd", "cnvd", "CNNVD", "CNVD"} {
		if !IsDomesticSource(s) {
			t.Fatalf("IsDomesticSource(%q) 应为 true", s)
		}
	}
	for _, s := range []string{"nvd", "cvelistv5", "osv", "avd", ""} {
		if IsDomesticSource(s) {
			t.Fatalf("IsDomesticSource(%q) 应为 false", s)
		}
	}
}

func TestHasCVEID(t *testing.T) {
	if !HasCVEID("CVE-2024-1234") {
		t.Fatal("CVE-2024-1234 应识别为 CVE")
	}
	if !HasCVEID("cve-2024-1234") {
		t.Fatal("大小写不敏感")
	}
	for _, s := range []string{"CNNVD-2024-001", "CNVD-2024-001", "GHSA-x", "", "CVE"} {
		if HasCVEID(s) {
			t.Fatalf("%q 不应识别为 CVE", s)
		}
	}
}

// TestChoosePrimaryID_NormalizesCase 覆盖 primary_id 大小写归一：
// CVE-/CNNVD-/CNVD- 前缀统一大写，其它来源保持原样（仅去空白）。
func TestChoosePrimaryID_NormalizesCase(t *testing.T) {
	cases := []struct {
		name       string
		candidates []string
		want       string
	}{
		{"小写 CVE 归一", []string{"cve-2024-0001"}, "CVE-2024-0001"},
		{"混合大小写 CVE 归一", []string{"Cve-2024-0001"}, "CVE-2024-0001"},
		{"只大写前缀，编号主体保持原样", []string{"cve-2024-abc"}, "CVE-2024-abc"},
		{"只大写前缀，主体含小写字母", []string{"cve-2024-Abc"}, "CVE-2024-Abc"},
		{"带空白的小写 CNNVD 归一", []string{" cnnvd-2024-0002 "}, "CNNVD-2024-0002"},
		{"带空白的小写 CNVD 归一", []string{" cnvd-2024-0003 "}, "CNVD-2024-0003"},
		{"GHSA 保持原样", []string{"GHSA-xxx"}, "GHSA-xxx"},
		{"OSV 保持原样", []string{"OSV-2024-1"}, "OSV-2024-1"},
		{"AVD 保持原样", []string{"  AVD-2024-9  "}, "AVD-2024-9"},
		{"小写 GHSA 保持原样", []string{"ghsa-xxx"}, "ghsa-xxx"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ChoosePrimaryID(tc.candidates); got != tc.want {
				t.Fatalf("ChoosePrimaryID(%q) = %q, 期望 %q", tc.candidates, got, tc.want)
			}
		})
	}
}

// TestChoosePrimaryID_NoCaseCollision 断言同一漏洞的大小写变体归一为同一个 ID，
// 与数据库 primary_id 的大小写敏感 UNIQUE 约束口径一致。
func TestChoosePrimaryID_NoCaseCollision(t *testing.T) {
	got := ChoosePrimaryID([]string{"cve-2024-0001"})
	other := ChoosePrimaryID([]string{"CVE-2024-0001"})
	if got != other {
		t.Fatalf("大小写变体应归一为同一 ID, 实际 %q 与 %q", got, other)
	}
}

// TestChoosePrimaryID_OnlyPrefixUppercased 断言只大写已知前缀，
// 编号主体保持来源原貌（真实 CVE 编号主体为数字，不受影响）。
func TestChoosePrimaryID_OnlyPrefixUppercased(t *testing.T) {
	cases := []struct {
		name       string
		candidates []string
		want       string
	}{
		{"小写 CVE 前缀", []string{"cve-2024-abc"}, "CVE-2024-abc"},
		{"小写 CVE 数字主体", []string{"cve-2024-0001"}, "CVE-2024-0001"},
		{"混合大小写主体保持原样", []string{"CVE-2024-aBc"}, "CVE-2024-aBc"},
		{"小写 CNNVD 前缀", []string{"cnnvd-2024-abc"}, "CNNVD-2024-abc"},
		{"小写 CNVD 前缀", []string{"cnvd-2024-abc"}, "CNVD-2024-abc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ChoosePrimaryID(tc.candidates); got != tc.want {
				t.Fatalf("ChoosePrimaryID(%q) = %q, 期望 %q", tc.candidates, got, tc.want)
			}
		})
	}
}
