// 本文件实现健康检查 GET /healthz（设计文档 §5 架构图、§9 运维接口表）。
//
// 语义：**不做鉴权**——负载均衡与容器探针拿不到会话 Cookie，
// 带鉴权就没法当探针用。返回体只暴露「服务是否活着」与依赖是否可用，
// 不泄露版本细节之外的任何内部信息。
package api

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
)

// healthzTimeout 是数据库探活超时。
//
// 探针必须在秒级返回，否则负载均衡会把健康的实例摘掉；
// 因此这里给一个短超时，超时即视为数据库不可用。
const healthzTimeout = 2 * time.Second

// healthzResponse 是健康检查的响应体。
type healthzResponse struct {
	// Status 是总体状态：ok / degraded。
	Status string `json:"status"`
	// Database 是数据库探活结果：ok / unavailable。
	Database string `json:"database"`
	// CheckedAt 是检查时间（RFC3339，UTC）。
	CheckedAt string `json:"checked_at"`
}

// handleHealthz 返回服务健康状态。
//
// 数据库不可用时返回 503，其余返回 200：
// 数据库是这个服务的核心依赖，连不上就等于不可用。
func (s *server) handleHealthz(c *gin.Context) {
	dbStatus := "ok"
	httpStatus := http.StatusOK

	if s.deps.Pool != nil {
		ctx, cancel := context.WithTimeout(c.Request.Context(), healthzTimeout)
		defer cancel()
		if err := s.deps.Pool.Ping(ctx); err != nil {
			dbStatus = "unavailable"
			httpStatus = http.StatusServiceUnavailable
		}
	} else {
		dbStatus = "unavailable"
		httpStatus = http.StatusServiceUnavailable
	}

	status := "ok"
	if dbStatus != "ok" {
		status = "degraded"
	}

	c.JSON(httpStatus, healthzResponse{
		Status:    status,
		Database:  dbStatus,
		CheckedAt: time.Now().UTC().Format(time.RFC3339),
	})
}
