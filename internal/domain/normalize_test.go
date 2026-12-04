package domain

import "testing"

// TestNormalizeSeverity 覆盖异形 severity 归一化：
// 大写 / 混合大小写 / 带空白一律归一，非法值回落 unknown。
func TestNormalizeSeverity(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"HIGH", "high"},
		{"high", "high"},
		{" critical ", "critical"},
		{"Critical", "critical"},
		{"MEDIUM", "medium"},
		{"low", "low"},
		{"bogus", "unknown"},
		{"", "unknown"},
		{"   ", "unknown"},
	}
	for _, tc := range cases {
		if got := NormalizeSeverity(tc.in); got != tc.want {
			t.Fatalf("NormalizeSeverity(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
}

// TestNormalizeStatus 覆盖异形 status 归一化：
// REJECTED / withdrawn 等大写取值归一，非法值回落 active。
func TestNormalizeStatus(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"REJECTED", "rejected"},
		{"rejected", "rejected"},
		{"  withdrawn ", "withdrawn"},
		{"Withdrawn", "withdrawn"},
		{"ACTIVE", "active"},
		{"active", "active"},
		{"PUBLISHED", "active"},
		{"bogus", "active"},
		{"", "active"},
	}
	for _, tc := range cases {
		if got := NormalizeStatus(tc.in); got != tc.want {
			t.Fatalf("NormalizeStatus(%q) = %q, 期望 %q", tc.in, got, tc.want)
		}
	}
}

// TestSeverityRankCaseInsensitive 断言 Rank() 大小写不敏感。
func TestSeverityRankCaseInsensitive(t *testing.T) {
	if Severity("HIGH").Rank() != SeverityHigh.Rank() {
		t.Fatalf("Severity(\"HIGH\").Rank() = %d, 期望 %d", Severity("HIGH").Rank(), SeverityHigh.Rank())
	}
	if Severity(" critical ").Rank() != SeverityCritical.Rank() {
		t.Fatalf("Severity(\" critical \").Rank() = %d, 期望 %d", Severity(" critical ").Rank(), SeverityCritical.Rank())
	}
	if Severity("bogus").Rank() != 0 {
		t.Fatalf("Severity(\"bogus\").Rank() = %d, 期望 0", Severity("bogus").Rank())
	}
	// 档位次序：critical > high > medium > low > unknown。
	ranks := []int{
		SeverityCritical.Rank(),
		SeverityHigh.Rank(),
		SeverityMedium.Rank(),
		SeverityLow.Rank(),
		SeverityUnknown.Rank(),
	}
	for i := 1; i < len(ranks); i++ {
		if ranks[i-1] <= ranks[i] {
			t.Fatalf("Rank 顺序错误: %v", ranks)
		}
	}
}

// TestStatusTerminalityCaseInsensitive 断言 Terminality() 大小写不敏感。
func TestStatusTerminalityCaseInsensitive(t *testing.T) {
	if Status("REJECTED").Terminality() != StatusRejected.Terminality() {
		t.Fatalf("Status(\"REJECTED\").Terminality() = %d, 期望 %d", Status("REJECTED").Terminality(), StatusRejected.Terminality())
	}
	if Status("  withdrawn ").Terminality() != StatusWithdrawn.Terminality() {
		t.Fatalf("Status(\"  withdrawn \").Terminality() = %d, 期望 %d", Status("  withdrawn ").Terminality(), StatusWithdrawn.Terminality())
	}
	if Status("").Terminality() != 0 {
		t.Fatalf("Status(\"\").Terminality() = %d, 期望 0", Status("").Terminality())
	}
	// 终态次序：rejected > withdrawn > active。
	if !(StatusRejected.Terminality() > StatusWithdrawn.Terminality() &&
		StatusWithdrawn.Terminality() > StatusActive.Terminality()) {
		t.Fatal("终态次序错误: rejected > withdrawn > active")
	}
}

// TestNormalizeVendorProductAlias 覆盖 vendor / product / alias 的归一化。
func TestNormalizeVendorProductAlias(t *testing.T) {
	if got := NormalizeVendor("  F5 Networks  "); got != "f5 networks" {
		t.Fatalf("NormalizeVendor = %q, 期望 %q", got, "f5 networks")
	}
	if got := NormalizeProduct("NGINX"); got != "nginx" {
		t.Fatalf("NormalizeProduct = %q, 期望 %q", got, "nginx")
	}
	// alias 归一口径：lower + 去掉全部空白与分隔符。
	if got := NormalizeAlias("  Apache   HTTP  Server "); got != "apachehttpserver" {
		t.Fatalf("NormalizeAlias = %q, 期望 %q", got, "apachehttpserver")
	}
	if got := NormalizeAlias("Apache HTTP Server"); got != "apachehttpserver" {
		t.Fatalf("NormalizeAlias = %q, 期望 %q", got, "apachehttpserver")
	}
	if got := NormalizeAlias("apache-http-server"); got != "apachehttpserver" {
		t.Fatalf("NormalizeAlias = %q, 期望 %q", got, "apachehttpserver")
	}
	// 内部空白（含制表符）一并删除，不折叠为空格。
	if got := NormalizeAlias("a\t\tb"); got != "ab" {
		t.Fatalf("NormalizeAlias = %q, 期望 %q", got, "ab")
	}
	// 归一后为空表示该别名不可用。
	if got := NormalizeAlias("   "); got != "" {
		t.Fatalf("NormalizeAlias(空白) = %q, 期望空串", got)
	}
}

// TestVersionRangeFallbackKey 覆盖版本区间兜底键：
// 固定 7 段（version_start|version_end|version_exact|last_affected|
// range_kind|start_exclusive|end_inclusive），缺失用空串，
// 7 段全空时回落到常量 UnspecifiedVersionRangeRaw。
func TestVersionRangeFallbackKey(t *testing.T) {
	got := VersionRangeFallbackKey(AffectedProduct{VersionStart: "1.0.0", VersionEnd: "2.0.0"})
	if got != "1.0.0|2.0.0|||||" {
		t.Fatalf("兜底键 = %q, 期望 %q", got, "1.0.0|2.0.0|||||")
	}
	got = VersionRangeFallbackKey(AffectedProduct{VersionExact: "3.0.0"})
	if got != "||3.0.0||||" {
		t.Fatalf("兜底键 = %q, 期望 %q", got, "||3.0.0||||")
	}
	got = VersionRangeFallbackKey(AffectedProduct{})
	if got != UnspecifiedVersionRangeRaw {
		t.Fatalf("各维度皆空时兜底键 = %q, 期望 %q", got, UnspecifiedVersionRangeRaw)
	}

	// 各维度独立成段：last_affected 与端点标志都参与兜底键。
	got = VersionRangeFallbackKey(AffectedProduct{
		VersionStart:        "1.0.0",
		VersionEnd:          "2.0.0",
		LastAffected:        "1.5.0",
		RangeKind:           "semver",
		VersionEndInclusive: true,
	})
	if got != "1.0.0|2.0.0||1.5.0|semver||true" {
		t.Fatalf("兜底键 = %q, 期望 %q", got, "1.0.0|2.0.0||1.5.0|semver||true")
	}

	// range_kind 取值 "unknown" 视为未声明（与数据库列默认值同义）。
	got = VersionRangeFallbackKey(AffectedProduct{VersionStart: "1.0.0", RangeKind: "unknown"})
	if got != "1.0.0||||||" {
		t.Fatalf("兜底键 = %q, 期望 %q", got, "1.0.0||||||")
	}
	// 布尔标志为假时写空串（假即"未声明更严格的端点语义"）。
	got = VersionRangeFallbackKey(AffectedProduct{VersionStart: "1.0.0", VersionStartExclusive: true})
	if got != "1.0.0|||||true|" {
		t.Fatalf("兜底键 = %q, 期望 %q", got, "1.0.0|||||true|")
	}
}

// TestVersionRangeFallbackKey_DimensionsDiffer 断言各维度不同即产生不同的兜底键：
// 只纳入 start/end/exact 会把语义不同的区间判为同一行，导致标志丢失。
func TestVersionRangeFallbackKey_DimensionsDiffer(t *testing.T) {
	base := AffectedProduct{VersionStart: "1.0.0", VersionEnd: "2.0.0"}
	withLast := base
	withLast.LastAffected = "1.5.0"
	withEndInclusive := base
	withEndInclusive.VersionEndInclusive = true
	withStartExclusive := base
	withStartExclusive.VersionStartExclusive = true
	withKind := base
	withKind.RangeKind = "semver"

	keys := map[string]string{}
	for name, p := range map[string]AffectedProduct{
		"base":           base,
		"lastAffected":   withLast,
		"endInclusive":   withEndInclusive,
		"startExclusive": withStartExclusive,
		"rangeKind":      withKind,
	} {
		keys[name] = VersionRangeFallbackKey(p)
	}
	if keys["base"] == keys["lastAffected"] {
		t.Fatalf("last_affected 不同应产生不同兜底键: %q", keys["base"])
	}
	if keys["base"] == keys["endInclusive"] {
		t.Fatalf("version_end_inclusive 不同应产生不同兜底键: %q", keys["base"])
	}
	if keys["base"] == keys["startExclusive"] {
		t.Fatalf("version_start_exclusive 不同应产生不同兜底键: %q", keys["base"])
	}
	if keys["base"] == keys["rangeKind"] {
		t.Fatalf("range_kind 不同应产生不同兜底键: %q", keys["base"])
	}
}

// TestEnsureVersionRangeRaw 断言 version_range_raw 非空不变量与归一化。
func TestEnsureVersionRangeRaw(t *testing.T) {
	p := EnsureVersionRangeRaw(AffectedProduct{
		Source:       " NVD ",
		Vendor:       " F5 ",
		Product:      " NGINX ",
		VersionStart: "1.0.0",
	})
	if p.VersionRangeRaw == "" {
		t.Fatal("VersionRangeRaw 必须非空")
	}
	if p.VersionRangeRaw != "1.0.0||||||" {
		t.Fatalf("VersionRangeRaw = %q, 期望 %q", p.VersionRangeRaw, "1.0.0||||||")
	}
	if p.Source != "nvd" || p.Vendor != "f5" || p.Product != "nginx" {
		t.Fatalf("归一化结果错误: %+v", p)
	}

	// 已有原文时保持原文。
	p = EnsureVersionRangeRaw(AffectedProduct{VersionRangeRaw: ">=1.0.0 <2.0.0"})
	if p.VersionRangeRaw != ">=1.0.0 <2.0.0" {
		t.Fatalf("VersionRangeRaw = %q, 期望保留原文", p.VersionRangeRaw)
	}

	// 幂等：对已规范化的记录再次规范化结果不变。
	once := EnsureVersionRangeRaw(AffectedProduct{Vendor: "F5", VersionStart: "1.0.0"})
	twice := EnsureVersionRangeRaw(once)
	if once.VersionRangeRaw != twice.VersionRangeRaw {
		t.Fatalf("兜底键不幂等: %q vs %q", once.VersionRangeRaw, twice.VersionRangeRaw)
	}
}

// TestEffectiveStatusStrongerTerminality 断言源级与漏洞级 status 都参与判定，取终态更强者。
func TestEffectiveStatusStrongerTerminality(t *testing.T) {
	r := SourceRecord{Status: StatusActive, Vulnerability: Vulnerability{Status: StatusRejected}}
	if got := r.EffectiveStatus(); got != StatusRejected {
		t.Fatalf("EffectiveStatus = %q, 期望 rejected", got)
	}
	r = SourceRecord{Status: StatusWithdrawn, Vulnerability: Vulnerability{Status: StatusActive}}
	if got := r.EffectiveStatus(); got != StatusWithdrawn {
		t.Fatalf("EffectiveStatus = %q, 期望 withdrawn", got)
	}
	r = SourceRecord{Status: StatusRejected, Vulnerability: Vulnerability{Status: StatusWithdrawn}}
	if got := r.EffectiveStatus(); got != StatusRejected {
		t.Fatalf("EffectiveStatus = %q, 期望 rejected", got)
	}
	// 大写取值同样有效。
	r = SourceRecord{Status: "REJECTED"}
	if got := r.EffectiveStatus(); got != StatusRejected {
		t.Fatalf("EffectiveStatus = %q, 期望 rejected", got)
	}
	// 都未声明时返回空串。
	r = SourceRecord{}
	if got := r.EffectiveStatus(); got != "" {
		t.Fatalf("EffectiveStatus = %q, 期望空串", got)
	}
}

// TestNormalizeAlias_ConvergesSpellings 断言同一产品的不同写法归一到同一唯一键：
// 这是别名归一的核心目的（跨分隔符收敛），也是 alias_norm 唯一键成立的前提。
func TestNormalizeAlias_ConvergesSpellings(t *testing.T) {
	const want = "apachehttpserver"
	spellings := []string{
		"Apache HTTP Server",
		"apache-http-server",
		"Apache_HTTP_Server",
		"  Apache   HTTP  Server  ",
		"APACHE HTTP SERVER",
		"Apache/HTTP/Server",
		"Apache.HTTP.Server",
	}
	for _, s := range spellings {
		got := NormalizeAlias(s)
		if got != want {
			t.Fatalf("NormalizeAlias(%q) = %q, 期望 %q", s, got, want)
		}
	}
}

// TestNormalizeAlias_EmptyMeansUnusable 断言归一后为空串表示该别名不可用，
// 调用方（Task 5 入库层）必须跳过空串，不得写入 alias_norm。
func TestNormalizeAlias_EmptyMeansUnusable(t *testing.T) {
	for _, s := range []string{"", "   ", "\t\n", "---", "()", "...", " / "} {
		if got := NormalizeAlias(s); got != "" {
			t.Fatalf("NormalizeAlias(%q) = %q, 期望空串（该别名不可用）", s, got)
		}
	}
}

// TestNormalizeAlias_KeepsMeaningfulSymbols 断言有区分意义的符号不被吞掉，
// 首尾残留符号被裁掉。
func TestNormalizeAlias_KeepsMeaningfulSymbols(t *testing.T) {
	if got := NormalizeAlias("C++"); got != "c++" {
		t.Fatalf("NormalizeAlias(\"C++\") = %q, 期望 %q", got, "c++")
	}
	if got := NormalizeAlias("C#"); got != "c#" {
		t.Fatalf("NormalizeAlias(\"C#\") = %q, 期望 %q", got, "c#")
	}
	if got := NormalizeAlias("《nginx》"); got != "nginx" {
		t.Fatalf("NormalizeAlias(\"《nginx》\") = %q, 期望 %q", got, "nginx")
	}
}
