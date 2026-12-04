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
		{"大小写不敏感的 CVE", []string{"ghsa-x", "cve-2024-1234"}, "cve-2024-1234"},
		{"去除首尾空白", []string{"  CVE-2024-1234  "}, "CVE-2024-1234"},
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

func TestSourcePriority(t *testing.T) {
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
		if got := SourcePriority(tc.source); got != tc.want {
			t.Fatalf("SourcePriority(%q) = %d, 期望 %d", tc.source, got, tc.want)
		}
	}
	if SourcePriority("cvelistv5") <= SourcePriority("nvd") {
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
