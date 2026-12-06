SET search_path = public;

-- 数据库升级脚本：v0.4.0 向量任务失败退避
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0008_embedding_retry_backoff.sql 的 DDL 保持一致：
--
--   ALTER TABLE embedding_jobs ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ;
--   CREATE INDEX IF NOT EXISTS idx_embedding_jobs_available
--       ON embedding_jobs (available_at)
--       WHERE status = 'pending' AND available_at IS NOT NULL;
--
-- 背景：全量回填时向量服务偶发 503（upstream connection failed）。
-- 旧口径下失败任务立刻回到 pending，下一轮又被捞出，三次重试在几秒内耗尽，
-- 整批 32 条被标成 failed——一次上游抖动报废一批数据。
-- available_at 让失败任务等退避时长到点再试。
--
-- 幂等性：加列与建索引都写成 IF NOT EXISTS，与应用内迁移可以共存。

-- 下次可见时间：NULL 表示立即可见。
ALTER TABLE embedding_jobs ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ;

-- 退避中的任务会被反复捞出，这里用部分索引把它们单独索引，
-- 避免 claim 的扫描随回填推进而变慢。
CREATE INDEX IF NOT EXISTS idx_embedding_jobs_available
    ON embedding_jobs (available_at)
    WHERE status = 'pending' AND available_at IS NOT NULL;
