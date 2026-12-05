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

	// MaxWindows 是一次同步允许的最大窗口轮数（<=0 表示用默认值）。
	//
	// 某些来源（NVD）单次查询有时间窗上限（120 天），首次全量需要几十个窗口
	// 才能覆盖；适配器每次只返回一个窗口，由本管线循环推进。
	//
	// 每轮结束都会持久化游标，所以进程中断只丢一个窗口的进度；
	// 迭代上限触达时按失败处理（写 sync_runs.status='failed'），避免
	// "一直在推进却永远到不了最新"的静默状态。
	MaxWindows int
}

// defaultMaxWindows 是窗口循环的默认迭代上限。
const defaultMaxWindows = 1000

// NewPipeline 创建管线。
func NewPipeline(pool *pgxpool.Pool, adapters []Adapter) *Pipeline {
	return &Pipeline{pool: pool, adapters: adapters}
}

// Run 同步单个来源。
//
// 返回值是本次同步的统计结果。适配器抓取失败时返回错误；
// 单条记录入库失败时只计入 Result.Failed，不影响其余记录。
//
// 窗口循环：某些来源单次查询有时间窗上限（NVD 120 天），适配器每次只返回一个
// 窗口，并用 Batch.Next.Extra["more"] 表示还有后续窗口、用
// Batch.Next.Extra["next_start"] 给出下一窗口起点。管线据此循环推进，
// **每轮结束立即持久化游标**（sync_state.cursor），这样进程中断只丢一个窗口的
// 进度，而不是整段全量。不产生 "more" 的来源只循环一次，行为与单批同步一致。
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

	maxWindows := p.MaxWindows
	if maxWindows <= 0 {
		maxWindows = defaultMaxWindows
	}

	var failures []string
	for window := 0; ; window++ {
		if err := ctx.Err(); err != nil {
			wrapped := fmt.Errorf("来源 %s 同步被取消：%w", source, err)
			p.failRun(ctx, runID, source, wrapped)
			return res, wrapped
		}

		batch, err := adapter.Fetch(ctx, cur)
		if err != nil {
			wrapped := fmt.Errorf("来源 %s 抓取失败：%w", source, err)
			p.failRun(ctx, runID, source, wrapped)
			return res, wrapped
		}

		res.Fetched += len(batch.Records)
		for _, rec := range batch.Records {
			if err := upsertRecord(ctx, p.pool, rec); err != nil {
				res.Failed++
				failures = append(failures, fmt.Sprintf("%s/%s：%v", rec.Source, rec.SourceID, err))
				continue
			}
			res.Upserted++
		}

		// 每轮结束立即持久化游标：中断时不会丢掉已入库窗口的进度。
		if err := p.saveCursor(ctx, source, batch.Next, len(batch.Records)); err != nil {
			wrapped := fmt.Errorf("来源 %s 保存游标失败：%w", source, err)
			p.failRun(ctx, runID, source, wrapped)
			return res, wrapped
		}

		// cur 必须先推进再判断是否还有后续窗口：finishRun 要读最后一轮的
		// 游标（适配器在游标里报告的"部分失败"就写在那里）。
		cur = batch.Next

		if !hasMoreWindows(batch.Next) {
			break
		}
		if window+1 >= maxWindows {
			wrapped := fmt.Errorf("来源 %s 达到窗口迭代上限 %d，剩余窗口留待下次同步", source, maxWindows)
			p.failRun(ctx, runID, source, wrapped)
			return res, wrapped
		}
	}

	if err := p.finishRun(ctx, runID, source, cur, res, failures); err != nil {
		return res, err
	}
	return res, nil
}

// hasMoreWindows 判断游标是否表示还有后续窗口。
//
// 约定：Batch.Next.Extra[ExtraKeyMore] 为 "true" 时表示还有（各适配器统一遵守，
// 见计划「窗口循环契约」）；键缺省或为其它值都视为没有后续窗口。
func hasMoreWindows(cur Cursor) bool {
	return strings.EqualFold(strings.TrimSpace(cur.Extra[ExtraKeyMore]), "true")
}

// saveCursor 持久化一轮结束后的游标与累计条数。
//
// 只更新游标与统计，不动 last_status —— 状态由 finishRun / failRun 统一写，
// 避免"窗口中途"被误标为失败。
func (p *Pipeline) saveCursor(ctx context.Context, source string, next Cursor, fetched int) error {
	cursorJSON, err := json.Marshal(next)
	if err != nil {
		return fmt.Errorf("序列化同步游标失败：%w", err)
	}
	const upsertState = `
		INSERT INTO sync_state (source, cursor, last_success_at, records_total)
		VALUES ($1, $2, NOW(), $3)
		ON CONFLICT (source) DO UPDATE SET
			cursor = EXCLUDED.cursor,
			last_success_at = NOW(),
			records_total = sync_state.records_total + EXCLUDED.records_total`
	if _, err := p.pool.Exec(ctx, upsertState, source, cursorJSON, fetched); err != nil {
		return fmt.Errorf("更新同步状态失败：%w", err)
	}
	return nil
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
//
// 用 context.WithoutCancel：调用点常常是 ctx 已被取消的路径（抓取返回
// context.Canceled、或循环前的取消检查），若沿用已取消的 ctx，
// 这里的写库会立刻失败，sync_runs 会停留在 'running'。
func (p *Pipeline) failRun(ctx context.Context, runID int64, source string, cause error) {
	ctx = context.WithoutCancel(ctx)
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

// finishRun 记录同步结果：写 sync_runs、标记 sync_state 成功。
//
// sync_runs.status 口径（M-7）：
//   - status='ok'：同步流程正常完成。**可能包含个别记录入库失败**——
//     失败条数记在 failed 列，失败原因记在 error 列；
//   - status='failed'：抓取/流程级异常（适配器报错、游标读取失败、
//     结果登记失败等），详见 failRun；**以及适配器上报的"部分失败"**
//     （游标 Extra[ExtraKeyErrors] 非空，例如 OSV 某个生态包 404、
//     其余生态正常入库）—— 数据不完整不能记成成功。
//
// 因此判断"某次同步是否健康"要同时看 status 与 failed 两列，
// 不能只看 status='ok' 就认为全部记录都入库了。
//
// 游标与 records_total **不在这里累加** —— 它们由每个窗口轮次结束时的
// saveCursor 逐轮累加（这样中断不会丢掉已入库窗口的进度）。
// finishRun 只负责补齐 last_status / last_error。
func (p *Pipeline) finishRun(ctx context.Context, runID int64, source string, next Cursor,
	res Result, failures []string) error {
	errMsg := ""
	if len(failures) > 0 {
		errMsg = strings.Join(failures, "；")
	}
	status := "ok"
	if adapterErr := strings.TrimSpace(next.Extra[ExtraKeyErrors]); adapterErr != "" {
		status = "failed"
		if errMsg != "" {
			errMsg = adapterErr + "；" + errMsg
		} else {
			errMsg = adapterErr
		}
	}
	const finishRun = `
		UPDATE sync_runs
		SET finished_at = NOW(), status = $5, fetched = $2, upserted = $3, failed = $4, error = NULLIF($6, '')
		WHERE id = $1`
	if _, err := p.pool.Exec(ctx, finishRun, runID, res.Fetched, res.Upserted, res.Failed, status, errMsg); err != nil {
		return fmt.Errorf("登记同步结果失败：%w", err)
	}

	const markState = `
		INSERT INTO sync_state (source, last_status, last_error)
		VALUES ($1, $2, NULLIF($3, ''))
		ON CONFLICT (source) DO UPDATE SET
			last_status = EXCLUDED.last_status,
			last_error = EXCLUDED.last_error`
	if _, err := p.pool.Exec(ctx, markState, source, status, errMsg); err != nil {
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
