package etl

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNoSyncState 表示该来源在 sync_state 里还没有记录。
var ErrNoSyncState = errors.New("etl: 该来源还没有同步状态记录")

// LastSourceStart 返回某个来源最近一次同步的开始时间。
//
// 用途：AVD 这类可选源有自己的抓取周期（默认 24h），调度前要先看
// 「距上次抓了多久」，没到周期就不该再打扰对方站点。
// sync_state 里没有该来源的记录时返回 ErrNoSyncState。
func LastSourceStart(ctx context.Context, pool *pgxpool.Pool, source string) (time.Time, error) {
	var started *time.Time
	err := pool.QueryRow(ctx,
		`SELECT last_started_at FROM sync_state WHERE source = $1`, source).Scan(&started)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, ErrNoSyncState
		}
		return time.Time{}, err
	}
	if started == nil {
		return time.Time{}, ErrNoSyncState
	}
	return *started, nil
}
