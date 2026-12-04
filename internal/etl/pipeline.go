package etl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Pipeline 调度漏洞来源适配器，并把抓取到的记录幂等入库。
//
// 管线负责的部分（适配器只负责取数）：
//   - 增量游标的读取与持久化（sync_state.cursor）；
//   - 每条记录独立入库，单条失败不影响其它记录（spec §10）；
//   - 同步结果统计（sync_runs：fetched / upserted / failed / error）。
type Pipeline struct {
	pool     *pgxpool.Pool
	adapters []Adapter
}

// NewPipeline 创建管线。
func NewPipeline(pool *pgxpool.Pool, adapters []Adapter) *Pipeline {
	return &Pipeline{pool: pool, adapters: adapters}
}

// Run 同步单个来源。
//
// 返回值是本次同步的统计结果。适配器抓取失败时返回错误；
// 单条记录入库失败时只计入 Result.Failed，不影响其余记录。
func (p *Pipeline) Run(ctx context.Context, source string) (Result, error) {
	var res Result
	adapter, err := p.adapter(source)
	if err != nil {
		return res, err
	}
	if p.pool == nil {
		return res, errors.New("管线未配置数据库连接池")
	}

	runID, err := p.startRun(ctx, source)
	if err != nil {
		return res, err
	}

	cur, err := p.loadCursor(ctx, source)
	if err != nil {
		p.failRun(ctx, runID, source, err)
		return res, err
	}

	batch, err := adapter.Fetch(ctx, cur)
	if err != nil {
		wrapped := fmt.Errorf("来源 %s 抓取失败：%w", source, err)
		p.failRun(ctx, runID, source, wrapped)
		return res, wrapped
	}

	res.Fetched = len(batch.Records)
	var failures []string
	for _, rec := range batch.Records {
		if err := upsertRecord(ctx, p.pool, rec); err != nil {
			res.Failed++
			failures = append(failures, fmt.Sprintf("%s/%s：%v", rec.Source, rec.SourceID, err))
			continue
		}
		res.Upserted++
	}

	if err := p.finishRun(ctx, runID, source, batch.Next, res, failures); err != nil {
		return res, err
	}
	return res, nil
}

// RunAll 依次同步全部已注册来源。
//
// 单个来源失败（适配器报错）不会阻塞其它来源：失败信息通过返回错误汇总，
// 各来源的统计结果照常返回。
func (p *Pipeline) RunAll(ctx context.Context) (map[string]Result, error) {
	out := make(map[string]Result, len(p.adapters))
	var errs []error
	for _, adapter := range p.adapters {
		res, err := p.Run(ctx, adapter.Name())
		out[adapter.Name()] = res
		if err != nil {
			errs = append(errs, fmt.Errorf("来源 %s 同步失败：%w", adapter.Name(), err))
		}
	}
	return out, errors.Join(errs...)
}

// adapter 按来源名查找适配器。
func (p *Pipeline) adapter(source string) (Adapter, error) {
	for _, a := range p.adapters {
		if a.Name() == source {
			return a, nil
		}
	}
	return nil, fmt.Errorf("未注册的来源适配器：%s", source)
}

// startRun 登记一次同步开始：写 sync_runs（running）并更新 sync_state。
func (p *Pipeline) startRun(ctx context.Context, source string) (int64, error) {
	const insertRun = `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ($1, NOW(), 'running')
		RETURNING id`
	var runID int64
	if err := p.pool.QueryRow(ctx, insertRun, source).Scan(&runID); err != nil {
		return 0, fmt.Errorf("登记同步开始失败：%w", err)
	}
	const upsertState = `
		INSERT INTO sync_state (source, last_started_at, last_status)
		VALUES ($1, NOW(), 'running')
		ON CONFLICT (source) DO UPDATE SET
			last_started_at = NOW(),
			last_status = 'running'`
	if _, err := p.pool.Exec(ctx, upsertState, source); err != nil {
		return runID, fmt.Errorf("更新同步状态失败：%w", err)
	}
	return runID, nil
}

// failRun 标记同步失败并记录错误。
func (p *Pipeline) failRun(ctx context.Context, runID int64, source string, cause error) {
	msg := ""
	if cause != nil {
		msg = cause.Error()
	}
	const finishRun = `
		UPDATE sync_runs
		SET finished_at = NOW(), status = 'failed', error = $2
		WHERE id = $1`
	_, _ = p.pool.Exec(ctx, finishRun, runID, msg)
	const failState = `
		INSERT INTO sync_state (source, last_status, last_error)
		VALUES ($1, 'failed', $2)
		ON CONFLICT (source) DO UPDATE SET
			last_status = 'failed',
			last_error = EXCLUDED.last_error`
	_, _ = p.pool.Exec(ctx, failState, source, msg)
}

// finishRun 记录同步结果：写 sync_runs、更新 sync_state（游标与累计条数）。
//
// sync_runs.status 口径（M-7）：
//   - status='ok'：同步流程正常完成。**可能包含个别记录入库失败**——
//     失败条数记在 failed 列，失败原因记在 error 列；
//   - status='failed'：只有抓取/流程级异常（适配器报错、游标读取失败、
//     结果登记失败等）才记该状态，详见 failRun。
//
// 因此判断"某次同步是否健康"要同时看 status 与 failed 两列，
// 不能只看 status='ok' 就认为全部记录都入库了。
func (p *Pipeline) finishRun(ctx context.Context, runID int64, source string, next Cursor,
	res Result, failures []string) error {
	errMsg := ""
	if len(failures) > 0 {
		errMsg = strings.Join(failures, "；")
	}
	const finishRun = `
		UPDATE sync_runs
		SET finished_at = NOW(), status = 'ok', fetched = $2, upserted = $3, failed = $4, error = NULLIF($5, '')
		WHERE id = $1`
	if _, err := p.pool.Exec(ctx, finishRun, runID, res.Fetched, res.Upserted, res.Failed, errMsg); err != nil {
		return fmt.Errorf("登记同步结果失败：%w", err)
	}

	cursorJSON, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("序列化同步游标失败：%w", err)
	}
	const upsertState = `
		INSERT INTO sync_state (source, cursor, last_success_at, last_status, last_error, records_total)
		VALUES ($1, $2, NOW(), 'ok', NULLIF($3, ''), $4)
		ON CONFLICT (source) DO UPDATE SET
			cursor = EXCLUDED.cursor,
			last_success_at = NOW(),
			last_status = 'ok',
			last_error = EXCLUDED.last_error,
			records_total = sync_state.records_total + EXCLUDED.records_total`
	if _, err := p.pool.Exec(ctx, upsertState, source, cursorJSON, errMsg, res.Fetched); err != nil {
		return fmt.Errorf("更新同步状态失败：%w", err)
	}
	return nil
}

// loadCursor 读取来源的增量游标。
func (p *Pipeline) loadCursor(ctx context.Context, source string) (Cursor, error) {
	const q = `SELECT cursor FROM sync_state WHERE source = $1`
	var payload []byte
	err := p.pool.QueryRow(ctx, q, source).Scan(&payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return Cursor{}, nil
	}
	if err != nil {
		return Cursor{}, fmt.Errorf("读取同步游标失败：%w", err)
	}
	if len(payload) == 0 {
		return Cursor{}, nil
	}
	var cur Cursor
	if err := json.Unmarshal(payload, &cur); err != nil {
		// 游标损坏时退回"全量同步"，不阻断管线。
		return Cursor{}, nil
	}
	return cur, nil
}
