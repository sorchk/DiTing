package etl

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// SourceStatus 是单个数据源的同步状态（运维界面用）。
//
// 状态来源分两处：
//   - sync_state：每个来源一行，保存增量游标与最近一次同步的结果；
//   - sync_runs：每次运行的流水，用来判断「现在是否正在跑」和最近一次的统计。
//
// 「是否正在跑」不能只看 sync_state.last_status：进程在同步途中被杀掉时，
// last_status 会永远停在 'running'。也不能只看 sync_runs 里有没有 running 行：
// 那行同样可能在进程被杀后残留下来，永远收不了尾。
//
// 因此判定口径是「有没有活跃会话持有该来源的 advisory lock」：
// 有实例真的在同步 → 它持着锁 → 运行中；只有残留行、没有实例持锁 →
// 上一轮被中断，状态归一为失败，界面不会一直显示「同步中」。
type SourceStatus struct {
	// Source 是来源标识（cvelistv5 / nvd / osv）。
	Source string `json:"source"`
	// Enabled 表示该来源是否在当前配置里启用。
	Enabled bool `json:"enabled"`
	// LastStartedAt 是最近一次同步开始时间。
	LastStartedAt *time.Time `json:"last_started_at"`
	// LastSuccessAt 是最近一次同步成功时间。
	LastSuccessAt *time.Time `json:"last_success_at"`
	// LastStatus 是最近一次的状态：ok / failed / running（从未同步过时为空）。
	LastStatus string `json:"last_status"`
	// LastError 是最近一次失败的原因（成功时为空）。
	LastError string `json:"last_error"`
	// RecordsTotal 是该来源累计入库的记录数。
	RecordsTotal int64 `json:"records_total"`
	// Running 表示当前是否真的有一轮同步在跑。
	Running bool `json:"running"`
	// RecentRun 是最近一次运行的统计（从未运行过时为 nil）。
	RecentRun *RecentRun `json:"recent_run"`
}

// RecentRun 是一次同步运行的流水记录。
type RecentRun struct {
	// Source 是来源标识。
	Source string `json:"source"`
	// StartedAt 是开始时间。
	StartedAt time.Time `json:"started_at"`
	// FinishedAt 是结束时间（进行中时为空）。
	FinishedAt *time.Time `json:"finished_at"`
	// Status 是运行状态：running / ok / failed。
	Status string `json:"status"`
	// Fetched 是抓取条数。
	Fetched int `json:"fetched"`
	// Upserted 是入库条数。
	Upserted int `json:"upserted"`
	// Failed 是失败条数。
	Failed int `json:"failed"`
	// Error 是失败原因。
	Error string `json:"error"`
}

// ListSourceStatuses 读取各来源的同步状态。
//
// enabled 是「当前启用的来源列表」——启停状态存在配置与系统设置里，
// 数据库只记录同步结果，不记录「是否启用」；因此这里由调用方补齐。
// 返回的列表按来源名排序，保证界面展示顺序稳定。
func ListSourceStatuses(ctx context.Context, pool *pgxpool.Pool, enabled []string) ([]SourceStatus, error) {
	if pool == nil {
		return nil, fmt.Errorf("未配置数据库连接池")
	}

	enabledSet := make(map[string]bool, len(enabled))
	for _, s := range enabled {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			enabledSet[s] = true
		}
	}

	rows, err := pool.Query(ctx, `
		SELECT source,
		       last_started_at,
		       last_success_at,
		       COALESCE(last_status, ''),
		       COALESCE(last_error, ''),
		       records_total
		  FROM sync_state`)
	if err != nil {
		return nil, fmt.Errorf("读取同步状态失败：%w", err)
	}
	defer rows.Close()

	statuses := make([]SourceStatus, 0, len(enabledSet))
	seen := make(map[string]bool, len(enabledSet))
	for rows.Next() {
		var st SourceStatus
		if err := rows.Scan(&st.Source, &st.LastStartedAt, &st.LastSuccessAt,
			&st.LastStatus, &st.LastError, &st.RecordsTotal); err != nil {
			return nil, fmt.Errorf("读取同步状态失败：%w", err)
		}
		st.Enabled = enabledSet[strings.ToLower(st.Source)]
		statuses = append(statuses, st)
		seen[strings.ToLower(st.Source)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取同步状态失败：%w", err)
	}

	runs, err := ListRecentRuns(ctx, pool)
	if err != nil {
		return nil, err
	}

	// 只在 sync_runs 里出现过的来源也要列出来。
	//
	// sync_state 与 sync_runs 是两张独立的表：sync_state 记录「该源的增量游标与
	// 最近结果」，sync_runs 记录「每次运行的流水」。一轮同步刚写完 sync_runs
	// 还没写 sync_state（或反之进程在中途被杀）时，两边会对不上。
	// 只看 sync_state 会漏掉这种来源——运维界面会以为它不存在，
	// 而它可能正在跑。
	for source := range runs {
		if seen[source] {
			continue
		}
		statuses = append(statuses, SourceStatus{
			Source:  source,
			Enabled: enabledSet[source],
		})
		seen[source] = true
	}

	// 库里还没有任何记录时（从未同步过），也要把已启用的来源列出来，
	// 否则运维界面会是空白，看不出「配了但没跑过」。
	for source := range enabledSet {
		if !seen[source] {
			statuses = append(statuses, SourceStatus{Source: source, Enabled: true})
			seen[source] = true
		}
	}

	for i := range statuses {
		run, ok := runs[strings.ToLower(statuses[i].Source)]
		if !ok || len(run) == 0 {
			// 没有任何流水：sync_state 里还卡着 running 只可能是残留状态。
			if statuses[i].LastStatus == "running" {
				markInterrupted(&statuses[i])
			}
			continue
		}
		statuses[i].RecentRun = &run[0]
		if run[0].Status != "running" {
			continue
		}
		// 有 running 行：还要确认真的有实例在跑。
		//
		// 判定靠 advisory lock 而不是行本身：多实例部署时另一个实例正在同步
		// （它持着锁），而上一个进程被杀留下的 running 行只是残留（没人持锁）。
		held, err := SourceLockHeld(ctx, pool, statuses[i].Source)
		if err != nil {
			// 探测失败时保守处理：宁可显示「运行中」，也不要误判为空闲——
			// 误判空闲会让两个实例同时同步同一个源。
			statuses[i].Running = true
			continue
		}
		if held {
			statuses[i].Running = true
			continue
		}
		// 没有任何实例持锁 → 上一轮被中断，残留的是状态值而不是真的在跑。
		markInterrupted(&statuses[i])
	}

	sort.Slice(statuses, func(i, j int) bool {
		return statuses[i].Source < statuses[j].Source
	})
	return statuses, nil
}

// markInterrupted 把「卡在 running」的残留状态归一为失败。
//
// 只改返回值，不写库：写库的收尾由 ReapInterruptedRuns 在服务启动时统一做
// （那里有锁保护，跨实例安全）。这里仅保证界面不会一直显示「同步中」，
// 手动触发也不会被残留状态挡住。
func markInterrupted(st *SourceStatus) {
	st.Running = false
	if st.LastStatus == "running" {
		st.LastStatus = "failed"
	}
	if st.LastError == "" {
		st.LastError = interruptedRunError
	} else {
		st.LastError += "（" + interruptedRunError + "）"
	}
	if st.RecentRun != nil && st.RecentRun.Status == "running" {
		st.RecentRun.Status = "failed"
		if st.RecentRun.Error == "" {
			st.RecentRun.Error = interruptedRunError
		}
		if st.RecentRun.FinishedAt == nil {
			finished := time.Now()
			st.RecentRun.FinishedAt = &finished
		}
	}
}

// ListRecentRuns 读取每个来源最近一次同步运行的流水。
//
// 返回 map[source][]RecentRun，每个来源一条（最近的一次）。
func ListRecentRuns(ctx context.Context, pool *pgxpool.Pool) (map[string][]RecentRun, error) {
	if pool == nil {
		return nil, fmt.Errorf("未配置数据库连接池")
	}

	rows, err := pool.Query(ctx, `
		SELECT DISTINCT ON (source) source, started_at, finished_at, status,
		       fetched, upserted, failed, COALESCE(error, '')
		  FROM sync_runs
		 ORDER BY source, started_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("读取同步流水失败：%w", err)
	}
	defer rows.Close()

	result := make(map[string][]RecentRun)
	for rows.Next() {
		var run RecentRun
		if err := rows.Scan(&run.Source, &run.StartedAt, &run.FinishedAt,
			&run.Status, &run.Fetched, &run.Upserted, &run.Failed, &run.Error); err != nil {
			return nil, fmt.Errorf("读取同步流水失败：%w", err)
		}
		key := strings.ToLower(run.Source)
		result[key] = []RecentRun{run}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取同步流水失败：%w", err)
	}
	return result, nil
}
