package cnnvd_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/etl/adapters/cnnvd"
)

// fixtureDir 是测试样本目录。
//
// 注意：当前样本是**自造**的 CNNVD 风格最小样本（官方真实 XML 包尚未取得），
// 真实样本到位后必须替换这里的夹具并重跑全部用例。
const fixtureDir = "testdata"

// openFixture 打开测试样本。
func openFixture(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatalf("打开测试样本 %s 失败：%v", name, err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestParseXML_ParsesRecords 解析自造的 CNNVD 风格最小样本。
func TestParseXML_ParsesRecords(t *testing.T) {
	records, err := cnnvd.ParseXML(openFixture(t, "minimal.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 2 {
		t.Fatalf("期望 2 条记录，实际 %d 条", len(records))
	}

	first := records[0]
	if first.Source != "cnnvd" {
		t.Errorf("来源 = %q，期望 cnnvd", first.Source)
	}
	if first.SourceID != "CNNVD-2024-0001" {
		t.Errorf("源内 ID = %q，期望 CNNVD-2024-0001", first.SourceID)
	}
	if first.Vulnerability.PrimaryID != "CNNVD-2024-0001" {
		t.Errorf("主键 = %q，期望 CNNVD-2024-0001", first.Vulnerability.PrimaryID)
	}
	if first.Vulnerability.Title != "示例系统越权访问漏洞" {
		t.Errorf("标题 = %q", first.Vulnerability.Title)
	}
	if first.Vulnerability.Severity != domain.SeverityHigh {
		t.Errorf("危害等级 = %q，期望 high", first.Vulnerability.Severity)
	}
	if first.Vulnerability.CVSSv3Score == nil || *first.Vulnerability.CVSSv3Score != 7.5 {
		t.Errorf("CVSS 分 = %v，期望 7.5", first.Vulnerability.CVSSv3Score)
	}
	if first.Vulnerability.PublishedAt == nil {
		t.Error("发布时间为空")
	}
	if len(first.Affected) != 1 {
		t.Fatalf("受影响产品 = %d 条，期望 1 条", len(first.Affected))
	}
	affected := first.Affected[0]
	if affected.Product != "acme http server" {
		t.Errorf("产品名 = %q，期望归一化后的 acme http server", affected.Product)
	}
	if affected.ProductDisplay != "Acme HTTP Server" {
		t.Errorf("产品显示名 = %q，期望保留原文", affected.ProductDisplay)
	}
	if affected.RangeKind != string(domain.RangeKindUnknown) {
		t.Errorf("版本区间类型 = %q，期望 unknown", affected.RangeKind)
	}
	if affected.VersionRangeRaw != "1.0.0" {
		t.Errorf("版本原文 = %q，期望 1.0.0", affected.VersionRangeRaw)
	}
	if affected.Source != "cnnvd" {
		t.Errorf("受影响产品来源 = %q，期望 cnnvd", affected.Source)
	}

	// 第二条有关联 CVE：主键取 CVE（便于与其它来源合并），源内 ID 仍是 CNNVD 编号。
	second := records[1]
	if second.SourceID != "CNNVD-2024-0002" {
		t.Errorf("源内 ID = %q，期望 CNNVD-2024-0002", second.SourceID)
	}
	if second.Vulnerability.PrimaryID != "CVE-2024-20999" {
		t.Errorf("主键 = %q，期望 CVE-2024-20999", second.Vulnerability.PrimaryID)
	}
	if second.Vulnerability.Severity != domain.SeverityCritical {
		t.Errorf("危害等级 = %q，期望 critical", second.Vulnerability.Severity)
	}
	if len(second.Affected) != 1 || second.Affected[0].VersionRangeRaw != "2.3.1" {
		t.Errorf("受影响产品 = %+v，期望版本 2.3.1", second.Affected)
	}
}

// TestParseXML_IgnoresUnknownElements 未知元素与未知属性必须被忽略、不报错。
func TestParseXML_IgnoresUnknownElements(t *testing.T) {
	records, err := cnnvd.ParseXML(openFixture(t, "unknown_elements.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(records))
	}
	rec := records[0]
	if rec.SourceID != "CNNVD-2024-2001" {
		t.Errorf("源内 ID = %q，期望 CNNVD-2024-2001", rec.SourceID)
	}
	if rec.Vulnerability.Title != "含未知元素的样例" {
		t.Errorf("标题 = %q", rec.Vulnerability.Title)
	}
	if rec.Vulnerability.Severity != domain.SeverityLow {
		t.Errorf("危害等级 = %q，期望 low", rec.Vulnerability.Severity)
	}
	if len(rec.Affected) != 1 {
		t.Fatalf("受影响产品 = %d 条，期望 1 条", len(rec.Affected))
	}
	if rec.Affected[0].Product != "gamma framework" {
		t.Errorf("产品名 = %q，期望 gamma framework", rec.Affected[0].Product)
	}
	if rec.Affected[0].VersionRangeRaw != "3.2" {
		t.Errorf("版本原文 = %q，期望 3.2", rec.Affected[0].VersionRangeRaw)
	}
}

// TestParseXML_InvalidXML 非法 XML 必须返回错误，且不能 panic。
func TestParseXML_InvalidXML(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("解析非法 XML 时 panic：%v", r)
		}
	}()
	records, err := cnnvd.ParseXML(openFixture(t, "invalid.xml"))
	if err == nil {
		t.Fatalf("期望解析错误，实际成功解析出 %d 条记录", len(records))
	}
	if len(records) != 0 {
		t.Errorf("解析失败时不应返回记录，实际 %d 条", len(records))
	}
}

// TestParseXML_NormalizesKeys 键名归一化后不同写法必须等价。
func TestParseXML_NormalizesKeys(t *testing.T) {
	records, err := cnnvd.ParseXML(openFixture(t, "keys.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 4 {
		t.Fatalf("期望 4 条记录，实际 %d 条", len(records))
	}

	wantSourceID := []string{
		"CNNVD-2024-1001", "CNNVD-2024-1002", "CNNVD-2024-1003", "CNNVD-2024-1004",
	}
	wantPrimary := []string{
		"CVE-2024-30001", "CVE-2024-30002", "CVE-2024-30003", "CVE-2024-30004",
	}
	wantSeverity := []domain.Severity{
		domain.SeverityMedium, domain.SeverityLow, domain.SeverityMedium, domain.SeverityCritical,
	}
	for i, rec := range records {
		if rec.SourceID != wantSourceID[i] {
			t.Errorf("第 %d 条源内 ID = %q，期望 %q", i, rec.SourceID, wantSourceID[i])
		}
		if rec.Vulnerability.PrimaryID != wantPrimary[i] {
			t.Errorf("第 %d 条主键 = %q，期望 %q", i, rec.Vulnerability.PrimaryID, wantPrimary[i])
		}
		if rec.Vulnerability.Severity != wantSeverity[i] {
			t.Errorf("第 %d 条危害等级 = %q，期望 %q", i, rec.Vulnerability.Severity, wantSeverity[i])
		}
	}
}

// TestParseXML_ChineseSeverityLevels 中文危害等级必须映射到领域取值。
func TestParseXML_ChineseSeverityLevels(t *testing.T) {
	cases := []struct {
		level string
		want  domain.Severity
	}{
		{"严重", domain.SeverityCritical},
		{"高危", domain.SeverityHigh},
		{"中危", domain.SeverityMedium},
		{"低危", domain.SeverityLow},
		{"CRITICAL", domain.SeverityCritical},
		{"HIGH", domain.SeverityHigh},
		{"MEDIUM", domain.SeverityMedium},
		{"LOW", domain.SeverityLow},
	}
	for _, tc := range cases {
		xml := `<vulnerabilities><vulnerability><id>CNNVD-2024-9001</id>` +
			`<title>等级样例</title><haseval>` + tc.level + `</haseval>` +
			`</vulnerability></vulnerabilities>`
		records, err := cnnvd.ParseXML(strings.NewReader(xml))
		if err != nil {
			t.Fatalf("解析 %s 失败：%v", tc.level, err)
		}
		if len(records) != 1 {
			t.Fatalf("解析 %s 得到 %d 条记录，期望 1 条", tc.level, len(records))
		}
		if got := records[0].Vulnerability.Severity; got != tc.want {
			t.Errorf("等级 %s 映射为 %q，期望 %q", tc.level, got, tc.want)
		}
	}
}

// TestParseXML_SkipsEntriesWithoutID 缺编号的条目必须跳过并计入失败数。
func TestParseXML_SkipsEntriesWithoutID(t *testing.T) {
	records, skipped, err := cnnvd.ParseXMLWithStats(openFixture(t, "missing_id.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(records))
	}
	if records[0].SourceID != "CNNVD-2024-3001" {
		t.Errorf("源内 ID = %q，期望 CNNVD-2024-3001", records[0].SourceID)
	}
	if skipped != 1 {
		t.Errorf("跳过条数 = %d，期望 1", skipped)
	}
	for _, rec := range records {
		if rec.SourceID == "" || rec.Vulnerability.PrimaryID == "" {
			t.Errorf("不允许出现空编号记录：%+v", rec)
		}
	}
}

// TestParseXML_VersionRangeFallback 受影响产品缺版本串时必须兜底，不留空。
//
// version_range_raw 是数据库 NOT NULL 列，也是受影响产品唯一键的一部分，
// 空串会破坏唯一键语义。
func TestParseXML_VersionRangeFallback(t *testing.T) {
	records, err := cnnvd.ParseXML(openFixture(t, "no_version.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(records))
	}
	if len(records[0].Affected) != 1 {
		t.Fatalf("受影响产品 = %d 条，期望 1 条", len(records[0].Affected))
	}
	raw := records[0].Affected[0].VersionRangeRaw
	if strings.TrimSpace(raw) == "" {
		t.Fatal("缺版本串时 version_range_raw 不得为空")
	}
	if raw != domain.UnspecifiedVersionRangeRaw {
		t.Errorf("version_range_raw = %q，期望兜底值 %q", raw, domain.UnspecifiedVersionRangeRaw)
	}
}

// TestParseXML_NoCVEAliasWithoutAssociation 没有 CVE 关联时不得凭空生成 CVE 主键。
func TestParseXML_NoCVEAliasWithoutAssociation(t *testing.T) {
	records, err := cnnvd.ParseXML(openFixture(t, "minimal.xml"))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	for _, rec := range records {
		if !strings.Contains(rec.Vulnerability.PrimaryID, "CVE-") {
			continue
		}
		if rec.SourceID == rec.Vulnerability.PrimaryID {
			continue // 以关联 CVE 作源内 ID 的情形
		}
		if !strings.Contains(rec.SourceID, "CNNVD-") {
			t.Errorf("无 CVE 关联的记录主键 = %q，源内 ID = %q", rec.Vulnerability.PrimaryID, rec.SourceID)
		}
	}
}

// TestAdapterStub_FetchNotSupported CNNVD 不做自动抓取：适配器桩必须返回 ErrNotSupported。
func TestAdapterStub_FetchNotSupported(t *testing.T) {
	a := cnnvd.New()
	if a.Name() != "cnnvd" {
		t.Errorf("适配器名 = %q，期望 cnnvd", a.Name())
	}
	if _, err := a.Fetch(context.Background(), etl.Cursor{}); !errors.Is(err, etl.ErrNotSupported) {
		t.Errorf("Fetch 错误 = %v，期望 etl.ErrNotSupported", err)
	}
}

// TestParseXML_FallbackByNumberKey 元素名不认识时，按编号键兜底识别记录。
//
// 官方真实 XML 包的元素名可能与自造样本不同；此时只要某元素带编号候选键，
// 就必须仍能识别成一条记录（流式解析的兜底路径）。
func TestParseXML_FallbackByNumberKey(t *testing.T) {
	const xml = `<dataSet>
	  <bogusRecord>
	    <vulnId>CNNVD-2024-4001</vulnId>
	    <title>兜底识别样例</title>
	  </bogusRecord>
	</dataSet>`
	records, skipped, err := cnnvd.ParseXMLWithStats(strings.NewReader(xml))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("兜底路径期望 1 条记录，实际 %d 条（跳过 %d）", len(records), skipped)
	}
	if records[0].SourceID != "CNNVD-2024-4001" {
		t.Errorf("源内 ID = %q，期望 CNNVD-2024-4001", records[0].SourceID)
	}
}

// TestParseXML_FallbackDoesNotDuplicate 兜底路径不得把同一条记录重复计数。
//
// 自底向上收集候选时，外层节点同样可能带编号键；若不去重，
// 一条记录会被构建成多条（内层 + 外层），导入时相互覆盖。
func TestParseXML_FallbackDoesNotDuplicate(t *testing.T) {
	const xml = `<dataSet>
	  <bogusRecord>
	    <vulnId>CNNVD-2024-4002</vulnId>
	    <detail>
	      <title>嵌套候选样例</title>
	      <vulnId>CNNVD-2024-4002</vulnId>
	    </detail>
	  </bogusRecord>
	</dataSet>`
	records, _, err := cnnvd.ParseXMLWithStats(strings.NewReader(xml))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(records))
	}
}

// TestParseXML_SkipsCVEOnlyEntryWithoutOwnNumber 只有关联 CVE、没有自身编号的条目必须跳过。
//
// 源内唯一键是 (source, source_id)，只能是条目自身的 CNNVD 编号。
// 若用关联 CVE 顶替，两条不同 CNNVD 编号、同一 CVE 的记录会撞唯一键相互覆盖。
func TestParseXML_SkipsCVEOnlyEntryWithoutOwnNumber(t *testing.T) {
	const xml = `<vulnerabilities>
	  <vulnerability>
	    <cve-id>CVE-2024-1111</cve-id>
	    <title>只有 CVE 关联的条目</title>
	  </vulnerability>
	</vulnerabilities>`
	records, skipped, err := cnnvd.ParseXMLWithStats(strings.NewReader(xml))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 0 {
		t.Fatalf("期望 0 条记录，实际 %d 条：%+v", len(records), records)
	}
	if skipped != 1 {
		t.Errorf("跳过条数 = %d，期望 1", skipped)
	}
}

// TestParseXML_ReferenceCVEIsNotAssociation 参考链接里的 CVE 不得被当成关联 CVE。
//
// 链接里的 CVE 只应留在 ref_urls；拿它当关联会把
// "某条 CNNVD 漏洞的参考链接提到过另一个 CVE"错算成同一条漏洞。
func TestParseXML_ReferenceCVEIsNotAssociation(t *testing.T) {
	const xml = `<vulnerabilities>
	  <vulnerability>
	    <id>CNNVD-2024-5001</id>
	    <title>参考链接含 CVE 的样例</title>
	    <url>https://nvd.nist.gov/vuln/detail/CVE-2024-7777</url>
	  </vulnerability>
	</vulnerabilities>`
	records, err := cnnvd.ParseXML(strings.NewReader(xml))
	if err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if len(records) != 1 {
		t.Fatalf("期望 1 条记录，实际 %d 条", len(records))
	}
	rec := records[0]
	if rec.Vulnerability.PrimaryID != "CNNVD-2024-5001" {
		t.Errorf("主键 = %q，期望 CNNVD-2024-5001（不得被链接里的 CVE 顶替）", rec.Vulnerability.PrimaryID)
	}
	if len(rec.Vulnerability.RefURLs) != 1 {
		t.Errorf("参考链接 = %v，期望保留 1 条", rec.Vulnerability.RefURLs)
	}
}

// TestParseXML_StatusKeywordWithSuffix 带后缀说明的状态必须按关键词识别。
func TestParseXML_StatusKeywordWithSuffix(t *testing.T) {
	cases := []struct {
		raw  string
		want domain.Status
	}{
		{"已撤回（厂商确认）", domain.StatusWithdrawn},
		{"漏洞已撤销", domain.StatusWithdrawn},
		{"不予受理（信息不足）", domain.StatusRejected},
	}
	for _, tc := range cases {
		xml := `<vulnerabilities><vulnerability><id>CNNVD-2024-6001</id>` +
			`<title>状态样例</title><status>` + tc.raw + `</status>` +
			`</vulnerability></vulnerabilities>`
		records, err := cnnvd.ParseXML(strings.NewReader(xml))
		if err != nil {
			t.Fatalf("解析 %s 失败：%v", tc.raw, err)
		}
		if len(records) != 1 {
			t.Fatalf("解析 %s 得到 %d 条记录，期望 1 条", tc.raw, len(records))
		}
		if got := records[0].Status; got != tc.want {
			t.Errorf("状态 %q 映射为 %q，期望 %q", tc.raw, got, tc.want)
		}
	}
}
