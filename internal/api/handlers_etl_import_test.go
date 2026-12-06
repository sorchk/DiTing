// 本文件是运维界面「导入」通道的测试：
//
//	POST /api/v1/etl/sources/:name/import
//
// 覆盖：来源列表补出 CNNVD 行、同步接口拒绝 CNNVD、导入接口的正常导入与各类拒绝。
//
// 用例刻意合并成几个：运维接口的每个用例都要建一次独立测试 schema（跑真实迁移），
// 单个用例成本不低，用例越碎整包越慢。
package api

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 导入接口在测试里的路径。
const etlImportTestPath = "/api/v1/etl/sources/:name/import"

// cnnvdSampleXML 是自造的 CNNVD 风格最小样本（两条记录）。
const cnnvdSampleXML = `<?xml version="1.0" encoding="UTF-8"?>
<vulnerabilities>
  <vulnerability>
    <id>CNNVD-2024-0001</id>
    <title>示例系统越权访问漏洞</title>
    <haseval>高危</haseval>
    <cvssScore>7.5</cvssScore>
    <description>攻击者可构造恶意请求绕过权限校验，获取未授权数据。</description>
    <publishDate>2024-03-01</publishDate>
    <affectedProducts>
      <product>
        <productName>Acme HTTP Server</productName>
        <version>1.0.0</version>
      </product>
    </affectedProducts>
  </vulnerability>
  <vulnerability>
    <id>CNNVD-2024-0002</id>
    <title>示例数据库拒绝服务漏洞</title>
    <haseval>严重</haseval>
    <cvssScore>9.8</cvssScore>
    <description>攻击者可通过特制查询导致数据库服务不可用。</description>
    <publishDate>2024-04-11</publishDate>
    <affectedProducts>
      <product>
        <productName>Beta DB</productName>
        <version>2.3.1</version>
      </product>
    </affectedProducts>
  </vulnerability>
</vulnerabilities>
`

// newImportEnv 建立导入接口的测试环境（沿用运维环境，额外注册导入路由）。
func newImportEnv(t *testing.T) *searchEnv {
	t.Helper()

	env := newOpsEnv(t)
	env.router.POST(
		etlImportTestPath,
		env.server.requireAuth(),
		env.server.requireAdmin(),
		env.server.handleImportETLSource,
	)
	return env
}

// importRequest 构造一次 multipart 上传请求。
//
// files 是「文件名 → 文件内容」的映射；每个键各传一个 part。
func importRequest(t *testing.T, env *searchEnv, source string, files map[string]string) *http.Request {
	t.Helper()

	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)
	for name, content := range files {
		part, err := writer.CreateFormFile("files", name)
		if err != nil {
			t.Fatalf("构造上传表单失败：%v", err)
		}
		if _, err := part.Write([]byte(content)); err != nil {
			t.Fatalf("写入上传内容失败：%v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("关闭上传表单失败：%v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/"+source+"/import", body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	return req
}

// doImport 发起一次导入请求并解析响应。
func doImport(t *testing.T, env *searchEnv, source string, files map[string]string) (*httptest.ResponseRecorder, etlImportResponse) {
	t.Helper()

	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, importRequest(t, env, source, files))

	var resp etlImportResponse
	if rr.Code == http.StatusOK {
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			t.Fatalf("解析响应失败：%v", err)
		}
	}
	return rr, resp
}

// findSource 在来源列表里找指定来源。
func findSource(items []etlSourceView, source string) *etlSourceView {
	for i := range items {
		if items[i].Source == source {
			return &items[i]
		}
	}
	return nil
}

// TestListETLSourcesMarksImportAndSync 断言来源列表里的能力标记：
// CNNVD 只带导入通道（并且即使从未导入过也要出现），常规来源只带同步通道。
func TestListETLSourcesMarksImportAndSync(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodGet, etlSourcesTestPath, nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	var resp etlSourcesResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}

	cnnvd := findSource(resp.Items, importSourceCNNVD)
	if cnnvd == nil {
		t.Fatalf("来源列表应包含 %s，实际 %+v", importSourceCNNVD, resp.Items)
	}
	if !cnnvd.Importable {
		t.Errorf("%s 的 Importable 应为 true", importSourceCNNVD)
	}
	if cnnvd.Syncable {
		t.Errorf("%s 的 Syncable 应为 false（它没有自动同步通道）", importSourceCNNVD)
	}

	nvd := findSource(resp.Items, "nvd")
	if nvd == nil {
		t.Fatalf("来源列表应包含 nvd，实际 %+v", resp.Items)
	}
	if !nvd.Syncable {
		t.Error("nvd 的 Syncable 应为 true")
	}
	if nvd.Importable {
		t.Error("nvd 的 Importable 应为 false")
	}
}

// TestTriggerETLSyncRejectsCNNVD 断言 CNNVD 不能走同步通道，
// 且提示里指明要用导入通道。
func TestTriggerETLSyncRejectsCNNVD(t *testing.T) {
	env := newOpsEnv(t)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/cnnvd/sync", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	rr := httptest.NewRecorder()
	env.router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("状态码应为 400，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	if !bytes.Contains(rr.Body.Bytes(), []byte("导入")) {
		t.Errorf("响应体应提示改用导入通道，实际：%s", rr.Body.String())
	}
}

// TestImportETLSourceImportsCNNVDXML 断言上传合法 XML 后数据入库并带回统计，
// 且重复导入是幂等的（新增 0 / 更新 2）。
func TestImportETLSourceImportsCNNVDXML(t *testing.T) {
	env := newImportEnv(t)

	rr, resp := doImport(t, env, "cnnvd", map[string]string{"minimal.xml": cnnvdSampleXML})
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	if resp.Source != "cnnvd" {
		t.Errorf("响应来源 = %q，期望 cnnvd", resp.Source)
	}
	if len(resp.Files) != 1 {
		t.Fatalf("应有 1 个文件结果，实际 %d", len(resp.Files))
	}
	if resp.Files[0].Error != "" {
		t.Errorf("导入不应有错误，实际：%s", resp.Files[0].Error)
	}
	if resp.Total != 2 || resp.Inserted != 2 || resp.Failed != 0 {
		t.Errorf("统计不符：total=%d inserted=%d failed=%d", resp.Total, resp.Inserted, resp.Failed)
	}

	// 数据应当真的落在库里。
	var count int
	err := env.pool.QueryRow(t.Context(),
		"SELECT COUNT(*) FROM vulnerability_sources WHERE source = 'cnnvd'").Scan(&count)
	if err != nil {
		t.Fatalf("查询入库记录失败：%v", err)
	}
	if count != 2 {
		t.Errorf("应入库 2 条 CNNVD 记录，实际 %d", count)
	}

	// 再导入一次：可重入，不产生重复记录。
	_, resp = doImport(t, env, "cnnvd", map[string]string{"minimal.xml": cnnvdSampleXML})
	if resp.Inserted != 0 || resp.Updated != 2 {
		t.Errorf("重复导入应为新增 0、更新 2，实际 inserted=%d updated=%d", resp.Inserted, resp.Updated)
	}
}

// TestImportETLSourceReportsFailures 断言坏文件被标记为失败、不入库，
// 且不支持导入的来源被拒绝。
func TestImportETLSourceReportsFailures(t *testing.T) {
	env := newImportEnv(t)

	// 一个不是 XML 的文件 + 一个损坏的 XML：两者都应记失败，一条都不入库。
	rr, resp := doImport(t, env, "cnnvd", map[string]string{
		"notes.txt":  "这不是漏洞包",
		"broken.xml": "<vulnerabilities><vulnerability>",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
	if len(resp.Files) != 2 {
		t.Fatalf("应有 2 个文件结果，实际 %d", len(resp.Files))
	}
	for _, file := range resp.Files {
		if file.Error == "" {
			t.Errorf("文件 %s 应被标记失败，实际：%+v", file.File, file)
		}
	}
	if resp.Inserted != 0 {
		t.Errorf("不应有任何入库记录，实际 inserted=%d", resp.Inserted)
	}

	// 不支持导入的来源直接拒绝。
	rr, _ = doImport(t, env, "nvd", map[string]string{"minimal.xml": cnnvdSampleXML})
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("状态码应为 400，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}
}

// TestImportETLSourceGuards 断言未登录、导入开关关闭两种情况下的拒绝，
// 以及导入后 CNNVD 的已入库明细可以查看。
func TestImportETLSourceGuards(t *testing.T) {
	env := newImportEnv(t)

	// 未登录。
	anonReq := httptest.NewRequest(http.MethodPost, "/api/v1/etl/sources/cnnvd/import", bytes.NewReader(nil))
	anonRR := httptest.NewRecorder()
	env.router.ServeHTTP(anonRR, anonReq)
	if anonRR.Code != http.StatusUnauthorized {
		t.Fatalf("未带会话应返回 401，实际 %d", anonRR.Code)
	}

	// 先正常导入一次，后面的明细断言才有数据。
	rr, _ := doImport(t, env, "cnnvd", map[string]string{"minimal.xml": cnnvdSampleXML})
	if rr.Code != http.StatusOK {
		t.Fatalf("导入状态码应为 200，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}

	// 导入开关关闭。
	t.Setenv("ETL_IMPORT_ENABLED", "0")
	rr, _ = doImport(t, env, "cnnvd", map[string]string{"minimal.xml": cnnvdSampleXML})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("导入开关关闭时应返回 403，实际 %d（响应体：%s）", rr.Code, rr.Body.String())
	}

	// CNNVD 的已入库明细可以查看（它靠导入通道入库，明细同样要能看）。
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/etl/sources/cnnvd/records", nil)
	listReq.AddCookie(&http.Cookie{Name: sessionCookieName, Value: env.cookie})
	listRR := httptest.NewRecorder()
	env.router.ServeHTTP(listRR, listReq)
	if listRR.Code != http.StatusOK {
		t.Fatalf("状态码应为 200，实际 %d（响应体：%s）", listRR.Code, listRR.Body.String())
	}
	var listResp etlSourceRecordsResponse
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析响应失败：%v", err)
	}
	if listResp.Total != 2 {
		t.Errorf("应查到 2 条 CNNVD 记录，实际 %d", listResp.Total)
	}
}
