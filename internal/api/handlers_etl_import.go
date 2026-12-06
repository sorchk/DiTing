// 本文件实现运维界面的「文件导入」通道：
//
//	POST /api/v1/etl/sources/:name/import
//
// 背景：CNNVD 官方接口需要前端签名，没法像其它来源那样自动抓取，
// 只能由管理员从官网下载 XML 包后手工导入（见 docs/etl/cnnvd.md）。
// 命令行早有 `diting import cnnvd` 通道，本文件把同一条通道接到运维界面上：
// 数据源表格里 CNNVD 那一行的「同步」按钮因此变成「导入」。
//
// 语义说明：
//   - 同步是异步的（要跑很久），但导入是**同步**的：请求体带 multipart 上传，
//     服务端边收边解析边入库，请求返回时已入库完毕并带回统计。
//     官方单包体量在百 MB 级，长连接是可接受的（服务端没设写超时）。
//   - 单个文件失败不影响其它文件：每个文件的成败单独记录，最后一起返回。
//   - 导入受 ETL_IMPORT_ENABLED 开关约束，与命令行通道是同一个开关。
package api

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"path"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/audit"
	"github.com/diting/diting/internal/etl"
)

// 导入通道的容量限制。
//
// 官方 XML 包的实测体量在几十到几百 MB，1 GiB/文件、4 GiB/次已经留足余量；
// 上限存在的意义是挡住「误传了一个 4 GB 的视频」这类事故，
// 而不是给正常导入设障。
const (
	// maxImportFiles 是单次导入允许上传的文件数上限。
	maxImportFiles = 50
	// maxImportFileBytes 是单个 XML 包的大小上限（1 GiB）。
	maxImportFileBytes int64 = 1 << 30
	// maxImportTotalBytes 是单次导入所有文件的总大小上限（4 GiB）。
	maxImportTotalBytes int64 = 4 << 30
)

// etlImportFileResult 是单个文件的导入结果。
type etlImportFileResult struct {
	// File 是文件名（只取基础名，不含客户端路径）。
	File string `json:"file"`
	// Total 是解析出的漏洞条数。
	Total int `json:"total"`
	// Inserted 是新增入库条数。
	Inserted int `json:"inserted"`
	// Updated 是幂等更新条数。
	Updated int `json:"updated"`
	// Failed 是解析或入库失败条数。
	Failed int `json:"failed"`
	// Error 是该文件的失败原因（成功时为空）。
	Error string `json:"error"`
}

// etlImportResponse 是 POST /etl/sources/:name/import 的响应体。
type etlImportResponse struct {
	// Source 是被导入的来源。
	Source string `json:"source"`
	// Files 是每个文件的导入结果。
	Files []etlImportFileResult `json:"files"`
	// Total 是所有文件的漏洞条数合计。
	Total int `json:"total"`
	// Inserted 是新增入库条数合计。
	Inserted int `json:"inserted"`
	// Updated 是幂等更新条数合计。
	Updated int `json:"updated"`
	// Failed 是失败条数合计。
	Failed int `json:"failed"`
}

// handleImportETLSource 导入某个来源的官方漏洞包（仅 admin，当前只支持 CNNVD）。
//
// 请求体是 multipart/form-data，字段名随意（每个带文件名的 part 都当做一个包）。
// 导入是同步的：返回时数据已经入库。
func (s *server) handleImportETLSource(c *gin.Context) {
	source := strings.ToLower(strings.TrimSpace(c.Param("name")))
	if source == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "来源不能为空")
		return
	}
	if !importableSource(source) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"来源 "+source+" 不支持文件导入（当前支持 cnnvd）")
		return
	}
	if etl.ImportDisabled() {
		respondError(c, http.StatusForbidden, codeInvalidRequest,
			"文件导入已通过 ETL_IMPORT_ENABLED 关闭")
		return
	}
	if s.deps.Pool == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "数据库连接池未配置")
		return
	}

	reader, err := c.Request.MultipartReader()
	if err != nil {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"请求必须是 multipart/form-data 文件上传")
		return
	}

	ctx := c.Request.Context()
	username := currentUsernameOf(c)
	s.writeAudit(c, audit.Event{
		Username: username,
		Action:   audit.ActionETLImportStart,
		Detail:   map[string]any{"source": source},
		IP:       s.clientIP(c),
	})

	// fail 统一处理「整个请求失败」的出口：写一条失败审计再返回错误。
	fail := func(status int, code, message string) {
		s.writeAudit(c, audit.Event{
			Username: username,
			Action:   audit.ActionETLImportFailed,
			Detail:   map[string]any{"source": source, "error": message},
			IP:       s.clientIP(c),
		})
		respondError(c, status, code, message)
	}

	results := make([]etlImportFileResult, 0, 4)
	var total, inserted, updated, failed int
	var totalBytes int64

	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			fail(http.StatusBadRequest, codeInvalidRequest, "读取上传内容失败："+err.Error())
			return
		}

		fileName := uploadFileName(part)
		if fileName == "" {
			// 表单里的普通字段，不是文件。
			part.Close()
			continue
		}
		if len(results) >= maxImportFiles {
			part.Close()
			fail(http.StatusBadRequest, codeInvalidRequest,
				fmt.Sprintf("单次最多导入 %d 个文件", maxImportFiles))
			return
		}

		result := etlImportFileResult{File: fileName}
		if !strings.EqualFold(path.Ext(fileName), ".xml") {
			result.Error = "不是 XML 文件（只接受 .xml 漏洞包）"
			results = append(results, result)
			part.Close()
			continue
		}

		// 边收边解析：请求体不进内存，也不落盘，解析器直接从网络流里读。
		counter := &countingReader{r: io.LimitReader(part, maxImportFileBytes+1)}
		stats, importErr := etl.ImportXML(ctx, s.deps.Pool, source, counter)
		part.Close()

		totalBytes += counter.n
		if totalBytes > maxImportTotalBytes {
			fail(http.StatusBadRequest, codeInvalidRequest,
				fmt.Sprintf("本次上传总大小超过上限（%d GiB）", maxImportTotalBytes>>30))
			return
		}
		if counter.n > maxImportFileBytes {
			importErr = fmt.Errorf("文件超过大小上限（%d GiB）", maxImportFileBytes>>30)
		}

		result.Total = stats.Total
		result.Inserted = stats.Inserted
		result.Updated = stats.Updated
		result.Failed = stats.Failed
		if importErr != nil {
			result.Error = importErr.Error()
		}
		results = append(results, result)

		total += stats.Total
		inserted += stats.Inserted
		updated += stats.Updated
		failed += stats.Failed
	}

	if len(results) == 0 {
		fail(http.StatusBadRequest, codeInvalidRequest, "没有收到任何文件")
		return
	}

	s.writeAudit(c, audit.Event{
		Username: username,
		Action:   audit.ActionETLImportEnd,
		Detail: map[string]any{
			"source":   source,
			"files":    len(results),
			"total":    total,
			"inserted": inserted,
			"updated":  updated,
			"failed":   failed,
		},
		IP: s.clientIP(c),
	})

	c.JSON(http.StatusOK, etlImportResponse{
		Source:   source,
		Files:    results,
		Total:    total,
		Inserted: inserted,
		Updated:  updated,
		Failed:   failed,
	})
}

// uploadFileName 取 part 的文件名，并去掉客户端可能带上的路径。
//
// Windows 浏览器上传时文件名可能是 "C:\\Users\\x\\a.xml"，
// 直接用会在日志与审计里留下本机路径，因此只保留基础名。
func uploadFileName(part *multipart.Part) string {
	name := strings.TrimSpace(part.FileName())
	if name == "" {
		return ""
	}
	name = strings.ReplaceAll(name, "\\", "/")
	name = path.Base(name)
	if name == "." || name == "/" {
		return ""
	}
	return name
}

// countingReader 统计实际读取的字节数。
type countingReader struct {
	// r 是底层读取器。
	r io.Reader
	// n 是已读取的字节数。
	n int64
}

// Read 读取数据并累计字节数。
func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
