// 本文件实现运维接口（设计文档 §9「M3-04 运维界面」）：
//
//	GET  /api/v1/etl/sources            列出数据源及同步状态
//	POST /api/v1/etl/sources/:name/sync 手动触发某个来源的同步
//	GET  /api/v1/etl/sources/:name/records 查看某个来源已入库的漏洞明细
//
// 语义说明：
//   - 同步可能跑很久（NVD 首次全量要几十个窗口），因此手动触发是**异步**的：
//     接口立即返回 202，进度通过 GET /etl/sources 观察（source.running 与 recent_run）。
//   - 触发前先检查来源是否受支持、是否已经在跑，避免重复堆积。
package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/etl"
	"github.com/diting/diting/internal/settings"
)

// etlSourceView 是数据源同步状态的对外视图（snake_case）。
type etlSourceView struct {
	// Source 是来源标识。
	Source string `json:"source"`
	// Enabled 表示该来源是否在当前配置里启用。
	Enabled bool `json:"enabled"`
	// LastStatus 是最近一次同步状态：ok / failed / running（从未同步过时为空）。
	LastStatus string `json:"last_status"`
	// LastError 是最近一次失败原因。
	LastError string `json:"last_error"`
	// LastStartedAt 是最近一次开始时间。
	LastStartedAt *string `json:"last_started_at"`
	// LastSuccessAt 是最近一次成功时间。
	LastSuccessAt *string `json:"last_success_at"`
	// RecordsTotal 是累计入库条数。
	RecordsTotal int64 `json:"records_total"`
	// Running 表示当前是否有一轮同步正在跑。
	Running bool `json:"running"`
	// Syncable 表示该来源支持同步通道（运维界面据此显示「同步」按钮）。
	Syncable bool `json:"syncable"`
	// Importable 表示该来源支持文件导入通道（运维界面据此显示「导入」按钮）。
	Importable bool `json:"importable"`
	// RecentRun 是最近一次运行的统计。
	RecentRun *etlRunView `json:"recent_run"`
}

// etlRunView 是一次同步运行的对外视图。
type etlRunView struct {
	// Status 是运行状态：running / ok / failed。
	Status string `json:"status"`
	// StartedAt 是开始时间。
	StartedAt string `json:"started_at"`
	// FinishedAt 是结束时间（进行中为空）。
	FinishedAt *string `json:"finished_at"`
	// Fetched 是抓取条数。
	Fetched int `json:"fetched"`
	// Upserted 是入库条数。
	Upserted int `json:"upserted"`
	// Failed 是失败条数。
	Failed int `json:"failed"`
	// Error 是失败原因。
	Error string `json:"error"`
}

// etlSourcesResponse 是 GET /etl/sources 的响应体。
type etlSourcesResponse struct {
	// Items 是各来源的同步状态。
	Items []etlSourceView `json:"items"`
}

// importSourceCNNVD 是 CNNVD 的来源标识。
//
// CNNVD 官方接口需要前端签名，没法自动抓取，只能手工导入官方 XML 包，
// 因此它只有导入通道、没有同步通道（见 docs/etl/cnnvd.md）。
const importSourceCNNVD = "cnnvd"

// importableSource 判断来源是否支持文件导入通道。
func importableSource(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), importSourceCNNVD)
}

// syncableSource 判断来源是否支持同步通道（能进调度队列、也能手动触发）。
func syncableSource(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "cvelistv5", "nvd", "osv", "avd":
		return true
	default:
		return false
	}
}

// etlSourceRecordView 是单条漏洞明细的对外视图。
type etlSourceRecordView struct {
	// PrimaryID 是漏洞的规范编号。
	PrimaryID string `json:"primary_id"`
	// SourceID 是来源自己的编号。
	SourceID string `json:"source_id"`
	// Title 是漏洞名称。
	Title string `json:"title"`
	// Severity 是危害等级。
	Severity string `json:"severity"`
	// Status 是漏洞状态。
	Status string `json:"status"`
	// PublishedAt 是漏洞发布时间（可能为空）。
	PublishedAt *string `json:"published_at"`
	// ModifiedAt 是漏洞最后修改时间（可能为空）。
	ModifiedAt *string `json:"modified_at"`
}

// etlSourceRecordsResponse 是 GET /etl/sources/:name/records 的响应体。
type etlSourceRecordsResponse struct {
	// Items 是当前页的漏洞明细。
	Items []etlSourceRecordView `json:"items"`
	// Total 是该来源明细的总条数（受关键字过滤影响）。
	Total int64 `json:"total"`
	// Page 是当前页码，从 1 开始。
	Page int `json:"page"`
	// PageSize 是每页条数。
	PageSize int `json:"page_size"`
}

// syncAcceptedResponse 是手动触发同步的响应体。
type syncAcceptedResponse struct {
	// Source 是被触发的来源。
	Source string `json:"source"`
	// Status 固定为 accepted，表示已受理并在后台执行。
	Status string `json:"status"`
}

// handleListETLSources 列出数据源及同步状态（仅 admin）。
func (s *server) handleListETLSources(c *gin.Context) {
	enabled := s.enabledSources(c.Request.Context())

	statuses, err := etl.ListSourceStatuses(c.Request.Context(), s.deps.Pool, enabled)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询同步状态失败")
		return
	}

	items := make([]etlSourceView, 0, len(statuses)+1)
	hasCNNVD := false
	for _, st := range statuses {
		view := newETLSourceView(st)
		if strings.EqualFold(view.Source, importSourceCNNVD) {
			hasCNNVD = true
		}
		items = append(items, view)
	}

	// CNNVD 走导入通道，不在默认启用的来源列表里；但运维界面必须能看到这一行，
	// 否则管理员找不到导入入口。固定补一行：从没导入过时状态是空的。
	if !hasCNNVD {
		items = append(items, etlSourceView{
			Source:     importSourceCNNVD,
			Enabled:    containsSourceName(enabled, importSourceCNNVD),
			Syncable:   false,
			Importable: true,
		})
	}

	c.JSON(http.StatusOK, etlSourcesResponse{Items: items})
}

// handleTriggerETLSync 手动触发某个来源的同步（仅 admin）。
//
// 异步执行：立即返回 202，实际同步在后台跑。
// 同一来源已有同步在跑时返回 409 —— 不是错误，但也不能重复排队。
func (s *server) handleTriggerETLSync(c *gin.Context) {
	name := strings.ToLower(strings.TrimSpace(c.Param("name")))
	if name == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "来源不能为空")
		return
	}

	// CNNVD 没有同步通道：官方接口需要前端签名，只能导入管理员下载的 XML 包。
	// 这里给出明确提示，避免管理员点了同步按钮后一头雾水。
	// 放在「是否启用」检查之前：CNNVD 通常不在 ETL_SOURCES 里，
	// 若先查启用，提示会变成「未启用或不受支持」，反而更让人困惑。
	if importableSource(name) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"来源 "+name+" 不支持自动同步，请使用「导入」通道（官方接口需前端签名，见 docs/etl/cnnvd.md）")
		return
	}

	if !containsSourceName(s.enabledSources(c.Request.Context()), name) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"来源 "+name+" 未启用或不受支持（当前启用："+strings.Join(s.enabledSources(c.Request.Context()), "、")+"）")
		return
	}

	// 其余来源按名单过滤：名单外的来源即便配在 ETL_SOURCES 里也不该被触发。
	if !syncableSource(name) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"来源 "+name+" 不支持自动同步（当前支持 cvelistv5 / nvd / osv / avd）")
		return
	}

	if s.deps.SyncTrigger == nil {
		respondError(c, http.StatusServiceUnavailable, codeInternal, "当前部署未启用同步触发器")
		return
	}

	// 已在跑就不再触发：advisory lock 本身也会挡住，但那时返回的是「跳过」，
	// 对运维来说没有「已在运行」这个明确提示更直观。
	if s.sourceRunning(c, name) {
		respondError(c, http.StatusConflict, codeInvalidRequest, "来源 "+name+" 正在同步中，请等待本轮完成")
		return
	}

	if err := s.deps.SyncTrigger(name, currentUsernameOf(c)); err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "触发同步失败："+err.Error())
		return
	}

	c.JSON(http.StatusAccepted, syncAcceptedResponse{Source: name, Status: "accepted"})
}

// handleListETLSourceRecords 列出某个来源已入库的漏洞明细（仅 admin）。
//
// 运维界面点击「累计条数」后打开的详情窗口用：
// 支持分页（默认每页 20 条）、按名称/编号模糊搜索、按漏洞时间排序。
func (s *server) handleListETLSourceRecords(c *gin.Context) {
	name := strings.ToLower(strings.TrimSpace(c.Param("name")))
	if name == "" {
		respondError(c, http.StatusBadRequest, codeInvalidRequest, "来源不能为空")
		return
	}

	// 只允许查已启用的来源：明细接口等于把库里的漏洞数据按来源摊开，
	// 不该成为探测未配置来源的后门。
	// 例外是支持导入的来源（CNNVD）：它靠导入通道入库，明细同样要能看。
	if !containsSourceName(s.enabledSources(c.Request.Context()), name) && !importableSource(name) {
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"来源 "+name+" 未启用或不受支持（当前启用："+strings.Join(s.enabledSources(c.Request.Context()), "、")+"）")
		return
	}

	sortField := strings.ToLower(strings.TrimSpace(c.Query("sort")))
	switch sortField {
	case "", "published_at", "published", "modified_at", "modified":
	default:
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"不支持的排序字段："+sortField+"（可用：published_at、modified_at）")
		return
	}
	sortOrder := strings.ToLower(strings.TrimSpace(c.Query("order")))
	switch sortOrder {
	case "", "asc", "desc":
	default:
		respondError(c, http.StatusBadRequest, codeInvalidRequest,
			"不支持的排序方向："+sortOrder+"（可用：asc、desc）")
		return
	}

	result, err := etl.ListSourceRecords(c.Request.Context(), s.deps.Pool, name, etl.RecordsQuery{
		Keyword:  c.Query("keyword"),
		Sort:     sortField,
		Order:    sortOrder,
		Page:     queryInt(c, "page", 1),
		PageSize: queryInt(c, "page_size", etl.RecordsDefaultPageSize),
	})
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询明细失败")
		return
	}

	items := make([]etlSourceRecordView, 0, len(result.Items))
	for _, rec := range result.Items {
		item := etlSourceRecordView{
			PrimaryID: rec.PrimaryID,
			SourceID:  rec.SourceID,
			Title:     rec.Title,
			Severity:  rec.Severity,
			Status:    rec.Status,
		}
		if rec.PublishedAt != nil {
			v := rec.PublishedAt.UTC().Format(time.RFC3339)
			item.PublishedAt = &v
		}
		if rec.ModifiedAt != nil {
			v := rec.ModifiedAt.UTC().Format(time.RFC3339)
			item.ModifiedAt = &v
		}
		items = append(items, item)
	}

	c.JSON(http.StatusOK, etlSourceRecordsResponse{
		Items:    items,
		Total:    result.Total,
		Page:     result.Page,
		PageSize: result.PageSize,
	})
}

// queryInt 读取整型查询参数，缺省或非法时返回 def。
func queryInt(c *gin.Context, name string, def int) int {
	raw := strings.TrimSpace(c.Query(name))
	if raw == "" {
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return v
}

// sourceRunning 判断来源当前是否有一轮同步在跑。
func (s *server) sourceRunning(c *gin.Context, name string) bool {
	statuses, err := etl.ListSourceStatuses(c.Request.Context(), s.deps.Pool, nil)
	if err != nil {
		// 查不到状态时按「不在跑」处理：真正的互斥由 advisory lock 兜底。
		return false
	}
	for _, st := range statuses {
		if strings.EqualFold(st.Source, name) {
			return st.Running
		}
	}
	return false
}

// enabledSources 列出当前启用的来源。
//
// ETL_SOURCES 之外，AVD 由自己的开关控制（默认关闭，M3-02）：
// 开关在系统设置里，改完立即生效，所以这里读设置而不是只读启动时的配置。
func (s *server) enabledSources(ctx context.Context) []string {
	enabled := append([]string(nil), s.deps.Cfg.ETLSources...)
	if s.deps.Settings == nil {
		return enabled
	}
	if v, err := s.deps.Settings.Effective(ctx, settings.KeyETLAVDEnabled, "false"); err == nil {
		if strings.EqualFold(strings.TrimSpace(v), "true") && !containsSourceName(enabled, "avd") {
			enabled = append(enabled, "avd")
		}
	}
	return enabled
}

// containsSourceName 判断来源名是否已在列表里。
func containsSourceName(list []string, name string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), name) {
			return true
		}
	}
	return false
}

// sourceEnabled 判断来源是否在当前配置里启用。
func (s *server) sourceEnabled(name string) bool {
	for _, src := range s.deps.Cfg.ETLSources {
		if strings.EqualFold(strings.TrimSpace(src), name) {
			return true
		}
	}
	return false
}

// newETLSourceView 把内部状态结构转成对外视图。
func newETLSourceView(st etl.SourceStatus) etlSourceView {
	view := etlSourceView{
		Source:       st.Source,
		Enabled:      st.Enabled,
		LastStatus:   st.LastStatus,
		LastError:    st.LastError,
		RecordsTotal: st.RecordsTotal,
		Running:      st.Running,
		Syncable:     syncableSource(st.Source),
		Importable:   importableSource(st.Source),
	}
	if st.LastStartedAt != nil {
		v := st.LastStartedAt.UTC().Format(time.RFC3339)
		view.LastStartedAt = &v
	}
	if st.LastSuccessAt != nil {
		v := st.LastSuccessAt.UTC().Format(time.RFC3339)
		view.LastSuccessAt = &v
	}
	if st.RecentRun != nil {
		run := etlRunView{
			Status:    st.RecentRun.Status,
			StartedAt: st.RecentRun.StartedAt.UTC().Format(time.RFC3339),
			Fetched:   st.RecentRun.Fetched,
			Upserted:  st.RecentRun.Upserted,
			Failed:    st.RecentRun.Failed,
			Error:     st.RecentRun.Error,
		}
		if st.RecentRun.FinishedAt != nil {
			v := st.RecentRun.FinishedAt.UTC().Format(time.RFC3339)
			run.FinishedAt = &v
		}
		view.RecentRun = &run
	}
	return view
}
