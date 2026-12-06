package etl

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/diting/diting/internal/domain"
	"github.com/diting/diting/internal/etl/adapters/cnnvd/cnnvdrec"
	"github.com/diting/diting/internal/etl/adapters/cvelistv5/cverec"
)

// ImportStats 是一次归档导入的统计。
//
// 口径：Total 是归档里发现的 CVE 记录条数，
// Inserted + Updated + Failed == Total。
type ImportStats struct {
	// Total 是归档里发现的 CVE 记录总数。
	Total int
	// Inserted 是首次入库（此前数据库里没有该来源记录）的条数。
	Inserted int
	// Updated 是命中已有记录、幂等更新（可重入导入的关键指标）的条数。
	Updated int
	// Failed 是解析或入库失败的条数。
	Failed int
}

// ImportDisabled 判断手工导入开关是否显式关闭。
//
// 开关名刻意与自动同步的 etl.enabled 区分开：手工导入是管理员的一次性动作，
// 不该因为关掉定时抓取而一并失效。
// 只有显式关闭（0 / false / off / no）才算关闭；未设置时默认允许导入。
//
// 命令行（diting import cnnvd）与运维界面（导入按钮）共用这一个开关：
// 关掉之后两条通道同时失效，不会出现「界面能点、命令行不让跑」的分裂。
func ImportDisabled() bool {
	raw := strings.TrimSpace(os.Getenv("ETL_IMPORT_ENABLED"))
	if raw == "" {
		return false
	}
	switch strings.ToLower(raw) {
	case "0", "false", "off", "no":
		return true
	default:
		return false
	}
}

// maxArchiveRecordBytes 限制单条 CVE 记录的大小（正常记录几十 KB）。
const maxArchiveRecordBytes = 32 << 20

// maxFailureMessage 限制写进 sync_runs.error 的失败信息长度。
const maxFailureMessage = 4000

// ImportCVEArchive 从 zip 归档导入 CVE 记录。
//
// 归档形态：上游 GitHub Releases 的每日全量资产
// `YYYY-MM-DD_all_CVEs_at_midnight.zip.zip` —— **双层 zip**：
// 外层 zip 里是一个内层 zip，内层 zip 里才是逐条 CVE JSON。
// 本函数两种形态都支持（外层直接放 CVE JSON 也可以）。
//
// 入库通道与增量管线完全一致（复用 upsertRecord），因此：
//   - **可重入**：同一份归档重复导入，行数不变；
//   - **可中断**：ctx 取消即返回，已入库的部分保持幂等。
//
// 注意：调用方需要保证目标库已执行过迁移（diting migrate）；
// 本函数不会自行建表。
func ImportCVEArchive(ctx context.Context, pool *pgxpool.Pool, r io.Reader) (ImportStats, error) {
	var stats ImportStats
	if pool == nil {
		return stats, errors.New("归档导入未配置数据库连接池")
	}
	if r == nil {
		return stats, errors.New("归档导入缺少输入流")
	}
	if err := ctx.Err(); err != nil {
		return stats, fmt.Errorf("归档导入已取消：%w", err)
	}

	zr, cleanup, err := openZipArchive(r)
	if err != nil {
		return stats, err
	}
	defer cleanup()

	// 已入库的来源记录（用于区分首次入库与幂等更新）。
	existing, err := loadArchiveSourceIDs(ctx, pool, cverec.Source)
	if err != nil {
		return stats, err
	}

	runID, err := startArchiveRun(ctx, pool, cverec.Source)
	if err != nil {
		return stats, err
	}

	var failures []string
	walkErr := walkArchive(ctx, zr, func(name string, rc io.Reader) error {
		stats.Total++
		raw, err := io.ReadAll(io.LimitReader(rc, maxArchiveRecordBytes))
		if err != nil {
			stats.Failed++
			failures = append(failures, fmt.Sprintf("%s：读取失败：%v", name, err))
			return nil
		}
		rec, err := cverec.Parse(raw, cveIDFromFileName(name))
		if err != nil {
			stats.Failed++
			failures = append(failures, fmt.Sprintf("%s：解析失败：%v", name, err))
			return nil
		}
		if err := upsertRecord(ctx, pool, rec); err != nil {
			stats.Failed++
			failures = append(failures, fmt.Sprintf("%s：入库失败：%v", rec.SourceID, err))
			return nil
		}
		if existing[rec.SourceID] {
			stats.Updated++
		} else {
			stats.Inserted++
			existing[rec.SourceID] = true
		}
		return nil
	})
	if walkErr != nil {
		_ = finishArchiveRun(ctx, pool, runID, stats, failures)
		return stats, fmt.Errorf("归档导入中断：%w", walkErr)
	}
	if err := finishArchiveRun(ctx, pool, runID, stats, failures); err != nil {
		return stats, err
	}
	return stats, nil
}

// ImportXML 把 XML 形态的官方漏洞包导入漏洞库（当前用于 CNNVD 手工导入通道）。
//
// 入库通道与增量管线完全一致（复用 upsertRecord），因此：
//   - **可重入**：同一份 XML 包重复导入，行数不变；
//   - **可中断**：ctx 取消即返回，已入库的部分保持幂等；
//   - **失败可见**：单条记录入库失败只计入 Failed 并继续处理下一条，
//     不会像整包解析失败那样中断整批。
//
// 整包 XML 解析失败（文件损坏、不是 XML 等）直接返回错误、不写库：
// 这种情况下继续处理只会产生半截数据。
//
// 缺编号（既没有 CNNVD 编号也没有关联 CVE）的条目由解析器跳过，
// 这里计入 Total 与 Failed，失败原因写进 sync_runs.error。
//
// 注意：调用方需要保证目标库已执行过迁移（diting migrate）。
func ImportXML(ctx context.Context, pool *pgxpool.Pool, source string, r io.Reader) (ImportStats, error) {
	var stats ImportStats
	if pool == nil {
		return stats, errors.New("XML 导入未配置数据库连接池")
	}
	if r == nil {
		return stats, errors.New("XML 导入缺少输入流")
	}
	if err := ctx.Err(); err != nil {
		return stats, fmt.Errorf("XML 导入已取消：%w", err)
	}
	if strings.TrimSpace(source) == "" {
		source = cnnvdrec.Source
	}
	// 来源白名单：这条通道的解析器是 CNNVD 专用的，
	// 允许任意来源名会在 vulnerability_sources 里造出"用 CNNVD 解析结果冒充别家来源"的记录。
	if !importXMLSources[source] {
		return stats, fmt.Errorf("XML 导入不支持来源 %q（当前只支持 %s）", source, cnnvdrec.Source)
	}

	// 先登记运行记录再解析：整包解析失败也要在 sync_runs 里留下 failed，
	// 否则管理端看到的是一条"从未开始"的导入，出问题时无从追查。
	runID, err := startArchiveRun(ctx, pool, source)
	if err != nil {
		return stats, err
	}

	// 解析失败时不写任何漏洞数据（避免半截数据），但运行记录要收尾。
	records, skipped, err := cnnvdrec.ParseXMLWithStats(r)
	if err != nil {
		// 用 WithoutCancel：ctx 已取消时也要把这条记录收尾，
		// 否则它会永远停在 running。
		failCtx := context.WithoutCancel(ctx)
		if failErr := failArchiveRun(failCtx, pool, runID, err); failErr != nil {
			return stats, errors.Join(err, failErr)
		}
		return stats, err
	}
	stats.Total = len(records) + skipped
	stats.Failed = skipped

	// 已入库的来源记录（用于区分首次入库与幂等更新）。
	existing, err := loadArchiveSourceIDs(ctx, pool, source)
	if err != nil {
		return stats, err
	}

	var failures []string
	if skipped > 0 {
		failures = append(failures, fmt.Sprintf("有 %d 条记录缺少编号，已跳过", skipped))
	}
	for _, rec := range records {
		rec = withSource(rec, source)
		if err := upsertRecord(ctx, pool, rec); err != nil {
			stats.Failed++
			failures = append(failures, fmt.Sprintf("%s：入库失败：%v", rec.SourceID, err))
			continue
		}
		if existing[rec.SourceID] {
			stats.Updated++
		} else {
			stats.Inserted++
			existing[rec.SourceID] = true
		}
	}
	if err := finishArchiveRun(ctx, pool, runID, stats, failures); err != nil {
		return stats, err
	}
	return stats, nil
}

// importXMLSources 是允许走 XML 手工导入通道的来源白名单。
var importXMLSources = map[string]bool{
	cnnvdrec.Source: true,
}

// withSource 把记录及其受影响产品统一到给定来源。
//
// 解析器固定产出 cnnvd 来源；这里的重写让调用方传入的 source 生效
// （记账与入库口径必须一致，否则 sync_runs 与 vulnerability_sources 会分家）。
func withSource(rec domain.SourceRecord, source string) domain.SourceRecord {
	rec.Source = source
	for i := range rec.Affected {
		rec.Affected[i].Source = source
	}
	return rec
}

// walkArchive 遍历归档里的 CVE 记录，对每条记录回调一次。
//
// 双层 zip 会被自动展开：外层里的 .zip 条目先落临时文件再打开
// （内层解开后约 1.4 GB，不能整块读进内存）。
func walkArchive(ctx context.Context, zr *zip.Reader, fn func(name string, rc io.Reader) error) error {
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(f.Name)
		lower := strings.ToLower(base)

		if strings.HasSuffix(lower, ".zip") {
			inner, cleanup, err := openNestedZip(ctx, f)
			if err != nil {
				return err
			}
			err = walkArchive(ctx, inner, fn)
			cleanup()
			if err != nil {
				return err
			}
			continue
		}

		if !strings.HasSuffix(lower, ".json") || !isCVEFileName(base) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("打开归档条目 %s 失败：%w", f.Name, err)
		}
		err = fn(base, rc)
		closeErr := rc.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return fmt.Errorf("关闭归档条目 %s 失败：%w", f.Name, closeErr)
		}
	}
	return nil
}

// openNestedZip 把内层 zip 条目落成临时文件并打开。
func openNestedZip(ctx context.Context, f *zip.File) (*zip.Reader, func(), error) {
	cleanup := func() {}
	rc, err := f.Open()
	if err != nil {
		return nil, cleanup, fmt.Errorf("打开嵌套归档 %s 失败：%w", f.Name, err)
	}
	defer rc.Close()

	tmp, err := os.CreateTemp("", "diting-cve-nested-*.zip")
	if err != nil {
		return nil, cleanup, fmt.Errorf("创建嵌套归档临时文件失败：%w", err)
	}
	cleanup = func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}

	copied, err := copyWithContext(ctx, tmp, rc)
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("解出嵌套归档 %s 失败：%w", f.Name, err)
	}
	if copied == 0 {
		cleanup()
		return nil, func() {}, fmt.Errorf("嵌套归档 %s 是空文件", f.Name)
	}
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("打开嵌套归档 %s 失败：%w", f.Name, err)
	}
	cleanup = func() {
		_ = zr.Close()
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}
	return &zr.Reader, cleanup, nil
}

// openZipArchive 打开 zip 归档。
//
// 优先用 io.ReaderAt（本地文件）直接打开，避免把几百 MB 的归档复制一遍；
// 输入不是可随机读的流时，先落到临时文件。
func openZipArchive(r io.Reader) (*zip.Reader, func(), error) {
	cleanup := func() {}
	if ra, ok := r.(io.ReaderAt); ok {
		if f, ok := r.(*os.File); ok {
			if st, err := f.Stat(); err == nil {
				zr, err := zip.NewReader(ra, st.Size())
				if err != nil {
					return nil, cleanup, fmt.Errorf("打开 zip 归档失败：%w", err)
				}
				return zr, cleanup, nil
			}
		}
	}

	tmp, err := os.CreateTemp("", "diting-cve-archive-*.zip")
	if err != nil {
		return nil, cleanup, fmt.Errorf("创建归档临时文件失败：%w", err)
	}
	cleanup = func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}
	if _, err := copyWithContext(context.Background(), tmp, r); err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("缓存归档到临时文件失败：%w", err)
	}
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		cleanup()
		return nil, func() {}, fmt.Errorf("打开 zip 归档失败：%w", err)
	}
	cleanup = func() {
		_ = zr.Close()
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	}
	return &zr.Reader, cleanup, nil
}

// copyWithContext 带取消检查地复制数据。
func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 256<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := src.Read(buf)
		if n > 0 {
			written, werr := dst.Write(buf[:n])
			total += int64(written)
			if werr != nil {
				return total, werr
			}
		}
		if errors.Is(err, io.EOF) {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// isCVEFileName 判断文件名是否是 CVE 记录文件（形如 CVE-2024-0001.json）。
func isCVEFileName(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".json") {
		return false
	}
	base := strings.TrimSuffix(lower, ".json")
	return strings.HasPrefix(base, "cve-") && len(base) > len("cve-")
}

// cveIDFromFileName 从文件名推断 CVE ID（正文缺 cveMetadata.cveId 时兜底）。
func cveIDFromFileName(name string) string {
	base := filepath.Base(name)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return strings.ToUpper(base)
}

// loadArchiveSourceIDs 读取该来源已入库的 source_id 集合。
func loadArchiveSourceIDs(ctx context.Context, pool *pgxpool.Pool, source string) (map[string]bool, error) {
	const q = `SELECT source_id FROM vulnerability_sources WHERE source = $1`
	rows, err := pool.Query(ctx, q, source)
	if err != nil {
		return nil, fmt.Errorf("读取已有来源记录失败：%w", err)
	}
	defer rows.Close()

	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("读取已有来源记录失败：%w", err)
		}
		out[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取已有来源记录失败：%w", err)
	}
	return out, nil
}

// startArchiveRun 登记一次归档导入开始。
func startArchiveRun(ctx context.Context, pool *pgxpool.Pool, source string) (int64, error) {
	const q = `
		INSERT INTO sync_runs (source, started_at, status)
		VALUES ($1, NOW(), 'running')
		RETURNING id`
	var runID int64
	if err := pool.QueryRow(ctx, q, source).Scan(&runID); err != nil {
		return 0, fmt.Errorf("登记归档导入失败：%w", err)
	}
	return runID, nil
}

// failArchiveRun 把归档导入记为失败（整包解析失败、读包失败等）。
//
// 与 finishArchiveRun 的区别只在 status：失败也要有 finished_at 与原因，
// 否则运行记录会一直停在 running。
func failArchiveRun(ctx context.Context, pool *pgxpool.Pool, runID int64, cause error) error {
	msg := cause.Error()
	if len(msg) > maxFailureMessage {
		msg = msg[:maxFailureMessage] + "…（截断）"
	}
	const q = `
		UPDATE sync_runs
		SET finished_at = NOW(), status = 'failed', error = $2
		WHERE id = $1`
	if _, err := pool.Exec(ctx, q, runID, msg); err != nil {
		return fmt.Errorf("登记归档导入失败结果失败：%w", err)
	}
	return nil
}

// finishArchiveRun 登记归档导入结果。
//
// 只写 sync_runs，**不动 sync_state.cursor** —— 归档导入不能覆盖增量游标。
func finishArchiveRun(ctx context.Context, pool *pgxpool.Pool, runID int64, stats ImportStats, failures []string) error {
	msg := strings.Join(failures, "；")
	if len(msg) > maxFailureMessage {
		msg = msg[:maxFailureMessage] + "…（截断）"
	}
	const q = `
		UPDATE sync_runs
		SET finished_at = NOW(), status = 'ok', fetched = $2, upserted = $3, failed = $4, error = NULLIF($5, '')
		WHERE id = $1`
	_, err := pool.Exec(ctx, q, runID, stats.Total, stats.Inserted+stats.Updated, stats.Failed, msg)
	if err != nil {
		return fmt.Errorf("登记归档导入结果失败：%w", err)
	}
	return nil
}
