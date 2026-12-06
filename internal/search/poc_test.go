package search

import (
	"strings"
	"testing"
)

// TestPocEvidenceFromRaw 断言各来源的官方 PoC 标记能被识别，
// 并且不认识的来源或非法 JSON 不会误判。
func TestPocEvidenceFromRaw(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		raw      string
		wantHit  bool
		wantText string
	}{
		{
			name:     "nvd 的 Exploit 标签",
			source:   "nvd",
			raw:      `{"references":[{"url":"https://x","tags":["Exploit"]}]}`,
			wantHit:  true,
			wantText: "nvd:references[].tags=Exploit",
		},
		{
			name:    "nvd 没有 Exploit 标签",
			source:  "nvd",
			raw:     `{"references":[{"url":"https://x","tags":["Vendor Advisory"]}]}`,
			wantHit: false,
		},
		{
			name:     "cvelistv5 的 cna 标签",
			source:   "cvelistv5",
			raw:      `{"containers":{"cna":{"references":[{"url":"https://x","tags":["exploit"]}]}}}`,
			wantHit:  true,
			wantText: "cvelistv5:cna.references[].tags=exploit",
		},
		{
			name:     "cvelistv5 的 adp 标签",
			source:   "cvelistv5",
			raw:      `{"containers":{"adp":[{"references":[{"url":"https://x","tags":["Exploit"]}]}]}}`,
			wantHit:  true,
			wantText: "cvelistv5:adp.references[].tags=exploit",
		},
		{
			name:    "cvelistv5 没有 exploit 标签",
			source:  "cvelistv5",
			raw:     `{"containers":{"cna":{"references":[{"url":"https://x"}]}}}`,
			wantHit: false,
		},
		{
			name:     "osv 的 exploit 类型",
			source:   "osv",
			raw:      `{"references":[{"type":"EXPLOIT","url":"https://x"}]}`,
			wantHit:  true,
			wantText: "osv:references[].type=exploit",
		},
		{
			name:    "osv 只有 advisory",
			source:  "osv",
			raw:     `{"references":[{"type":"ADVISORY","url":"https://x"}]}`,
			wantHit: false,
		},
		{
			name:     "avd 的 status",
			source:   "avd",
			raw:      `{"status":"PoC available"}`,
			wantHit:  true,
			wantText: "avd:status=PoC",
		},
		{
			name:    "不认识的来源",
			source:  "unknown",
			raw:     `{"references":[{"tags":["Exploit"]}]}`,
			wantHit: false,
		},
		{
			name:    "非法 JSON",
			source:  "nvd",
			raw:     `not-json`,
			wantHit: false,
		},
		{
			name:    "空内容",
			source:  "nvd",
			raw:     "",
			wantHit: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hit, evidence := pocEvidenceFromRaw(tc.source, []byte(tc.raw))
			if hit != tc.wantHit {
				t.Fatalf("命中 = %v，期望 %v（证据 %q）", hit, tc.wantHit, evidence)
			}
			if tc.wantHit && evidence != tc.wantText {
				t.Errorf("证据 = %q，期望 %q", evidence, tc.wantText)
			}
			if !tc.wantHit && evidence != "" {
				t.Errorf("未命中时证据应为空，实际 %q", evidence)
			}
		})
	}
}

// TestPocURLHit 断言启发式链接识别的范围。
func TestPocURLHit(t *testing.T) {
	hits := []string{
		"https://www.exploit-db.com/exploits/12345",
		"https://packetstormsecurity.com/files/1234",
		"http://packetstormsecurity.net/files/1",
		"https://www.seebug.org/poc/SSV-1",
		"https://vulners.com/cve/CVE-2024-0001",
		"https://github.com/someone/repo-poc",
	}
	for _, u := range hits {
		if !pocURLHit(u) {
			t.Errorf("链接 %s 应命中 PoC 特征", u)
		}
	}

	misses := []string{
		"",
		"https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
		"https://github.com/someone/repo",
		"https://example.com/blog/exploit-analysis",
	}
	for _, u := range misses {
		if pocURLHit(u) {
			t.Errorf("链接 %s 不应命中 PoC 特征", u)
		}
	}
}

// TestPocSummaryFromDescription 断言描述里的 PoC 片段能被截取，
// 没有则返回空串（宁可空着也不编）。
func TestPocSummaryFromDescription(t *testing.T) {
	if got := pocSummaryFromDescription(""); got != "" {
		t.Errorf("空描述应返回空串，实际 %q", got)
	}
	if got := pocSummaryFromDescription("普通漏洞描述，没有任何可利用内容。"); got != "" {
		t.Errorf("无 PoC 描述应返回空串，实际 %q", got)
	}
	got := pocSummaryFromDescription("漏洞细节。POC: python exploit.py")
	if !strings.Contains(got, "POC") {
		t.Errorf("应截取到 PoC 片段，实际 %q", got)
	}
	long := "POC" + strings.Repeat("x", 2000)
	got = pocSummaryFromDescription(long)
	if len([]rune(got)) > PoCSummaryMaxRunes {
		t.Errorf("片段长度 = %d，期望不超过 %d", len([]rune(got)), PoCSummaryMaxRunes)
	}
}

// TestContainsExploitIntent 断言「可利用意图」的识别。
func TestContainsExploitIntent(t *testing.T) {
	for _, kw := range []string{"poc", "Exploit", "exploitable", "可利用", "利用链", "复现步骤", "利用代码"} {
		if !containsExploitIntent(kw) {
			t.Errorf("关键词 %q 应识别为可利用意图", kw)
		}
	}
	for _, kw := range []string{"", "远程代码执行", "信息泄露"} {
		if containsExploitIntent(kw) {
			t.Errorf("关键词 %q 不应识别为可利用意图", kw)
		}
	}
}

// TestPocRankOf 断言 PoC 置信度到排序权重的映射。
func TestPocRankOf(t *testing.T) {
	if got := pocRankOf(PoCInfo{Confidence: PoCConfidenceSource}); got != 2 {
		t.Errorf("权威级权重 = %d，期望 2", got)
	}
	if got := pocRankOf(PoCInfo{Confidence: PoCConfidenceHeuristic}); got != 1 {
		t.Errorf("启发式级权重 = %d，期望 1", got)
	}
	if got := pocRankOf(PoCInfo{Confidence: PoCConfidenceNone}); got != 0 {
		t.Errorf("无信号权重 = %d，期望 0", got)
	}
}

// TestNewEmptyPoC 断言「无信号」的 PoC 结构体字段齐全。
func TestNewEmptyPoC(t *testing.T) {
	info := newEmptyPoC()
	if info.Available {
		t.Error("无信号时 available 应为 false")
	}
	if info.Confidence != PoCConfidenceNone {
		t.Errorf("置信度 = %q，期望 none", info.Confidence)
	}
	if info.Evidence == nil || info.URLs == nil {
		t.Error("证据与链接应是非 nil 空数组，便于调用方直接取值")
	}
	if info.Summary != "" {
		t.Errorf("摘要应为空串，实际 %q", info.Summary)
	}
}
