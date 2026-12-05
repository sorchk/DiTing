// 本文件实现运维接口 GET /api/v1/etl/backfill（设计文档 §9，任务 M2-02 / D19）。
//
// 语义：返回向量回填进度（total / pending / processing / done / failed / embedded），
// 供 admin 运维页与发布前检查（pending = 0）使用。只读，不触发回填。
package api

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/diting/diting/internal/vector"
)

// backfillResponse 是回填进度的对外视图。
//
// 字段全为 snake_case，与前端约定一致（§9「REST 响应体使用 snake_case 字段名」）。
type backfillResponse struct {
	Total      int64  `json:"total"`
	Pending    int64  `json:"pending"`
	Processing int64  `json:"processing"`
	Done       int64  `json:"done"`
	Failed     int64  `json:"failed"`
	Embedded   int64  `json:"embedded"`
	Model      string `json:"model"`
	Dim        int    `json:"dim"`
	// Ready 是「回填是否完成」的便捷判断（pending + processing = 0）。
	//
	// 前端与发布检查都用它，避免在客户端重复拼这个条件；
	// D19 要求「首次全量回填完成（pending = 0）才算交付」。
	Ready bool `json:"ready"`
}

// handleBackfillProgress 返回向量回填进度（仅 admin）。
func (s *server) handleBackfillProgress(c *gin.Context) {
	p, err := vector.Progress(c.Request.Context(), s.deps.Pool)
	if err != nil {
		respondError(c, http.StatusInternalServerError, codeInternal, "查询回填进度失败")
		return
	}

	c.JSON(http.StatusOK, backfillResponse{
		Total:      p.Total,
		Pending:    p.Pending,
		Processing: p.Processing,
		Done:       p.Done,
		Failed:     p.Failed,
		Embedded:   p.Embedded,
		Model:      p.Model,
		Dim:        p.Dim,
		Ready:      p.Pending == 0 && p.Processing == 0,
	})
}
