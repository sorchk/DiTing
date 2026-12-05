-- 迁移 0008：向量任务的失败退避（设计文档 §6.3，任务 M2-02）。
--
-- 背景：全量回填时向量服务偶发返回 503（upstream connection failed）。
-- 0007 之前，失败的任务立刻回到 pending，下一轮 RunOnce 又把它捞出来重试，
-- 三次尝试在几秒内耗尽 → 整批 32 条被标成 failed。
-- 实际上上游只是短暂不可用，这些记录本可以重试成功。
--
-- 修法：给任务加「下次可见时间」available_at。
--   - retry 时写入 available_at = NOW() + 退避时长，claim 时跳过还没到时间的行；
--   - 达到重试上限仍失败的记录照旧落 failed，不阻塞其他记录（§6.3）。
-- 这样三次尝试被拉开到秒级间隔，短暂抖动不会把整批记录判死。
--
-- 注意：迁移器在单个事务内执行整个迁移文件，因此不能用
-- CREATE INDEX CONCURRENTLY（事务内不支持）。

-- 下次可见时间：NULL 表示立即可见。
ALTER TABLE embedding_jobs ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ;

-- 退避中的任务会被反复捞出，这里用部分索引把「有退避时间」的行单独索引，
-- 避免 claim 的扫描随着回填推进而变慢。
CREATE INDEX IF NOT EXISTS idx_embedding_jobs_available
    ON embedding_jobs (available_at)
    WHERE status = 'pending' AND available_at IS NOT NULL;
