package etl

import "context"

// triggerKey 是「本次同步由人手动触发」的上下文标记。
type triggerKey struct{}

// WithManualTrigger 给上下文打上「手动触发」标记。
//
// 用途：某些可选源有自己的抓取周期（例如 AVD 默认 24h 一次）。
// 定时调度到点才抓；但管理员在运维界面上手动点了同步，是明确意图，
// 不应该被周期挡住。用上下文标记把这两条路径区分开，
// 适配器工厂据此决定是否跳过周期检查。
func WithManualTrigger(ctx context.Context) context.Context {
	return context.WithValue(ctx, triggerKey{}, true)
}

// IsManualTrigger 判断上下文是否由手动触发而来。
func IsManualTrigger(ctx context.Context) bool {
	v, _ := ctx.Value(triggerKey{}).(bool)
	return v
}
