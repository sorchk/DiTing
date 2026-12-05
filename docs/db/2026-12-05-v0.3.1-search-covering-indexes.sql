SET search_path = public;

-- 数据库升级脚本：v0.3.1 检索覆盖索引
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0006_search_covering_indexes.sql 的 DDL
-- 保持一致：两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
--
-- 背景：结构化检索（software_name + version）在真实数据量下 P95 超标。
-- PRD 第 28 行「结构化模糊匹配（默认）P0 … P95 延迟 ≤500ms」、第 73 行
-- 「纯工程检索 P95 ≤500ms」、第 295 行验收项「纯工程模糊匹配（software_name +
-- version），P95 ≤500ms」。
--
-- 实测（2026-12-05，真实库：vulnerabilities 65.7 万行 / affected_products 118 万行，
-- 40 个高频产品样本）：
--   - 无覆盖索引：P50=55ms P95=833ms（不达标）
--   - 仅 affected_products 侧覆盖索引：P95=468ms（达标）
--   - 仅 vulnerabilities 侧覆盖索引：P95=750ms（不达标）
--   - 两个索引同时存在：P50=55ms P95=312ms（达标）
--
-- 两个索引各解决一半问题，缺一不可：
--
-- 1) idx_affected_product_vuln ON affected_products (product, vendor, vulnerability_id)
--    检索第一步「候选产品 → 命中的漏洞集合」要对候选对的受影响产品行去重。
--    原有 idx_affected_product (product, vendor) 不含 vulnerability_id，
--    去重必须回表，Index Only Scan 走不了；补上后整段变成
--    Index Only Scan + HashAggregate，实测 672ms → 227ms。
--
-- 2) idx_vuln_cover ON vulnerabilities (id) INCLUDE (cvss_v3_score, published_at, primary_id, status)
--    检索第二步「命中漏洞集合 → 按 cvss 排序取前 20 条」在命中集有两万多条时，
--    planner 会选 Hash Join + Seq Scan on vulnerabilities（整表 65.7 万行）。
--    这个覆盖索引让「按 id 取排序窄列」变成 Index Only Scan，不再回表读宽列；
--    配合检索实现的两段式查询（先取排序窄列，再按主键回表补当前页宽列），
--    把这一步压到 100ms 上下。
--
-- 之所以不用「(cvss_v3_score DESC, published_at DESC, primary_id) INCLUDE (id, status)」
-- 这种有序覆盖索引：实测 planner 不会选它——命中集是两万多行的等值集合，
-- 有序索引必须扫到足够多的行才能凑够 top-20，早停收益抵不过扫描代价。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-05-v0.3.1-search-covering-indexes.sql
--
-- 说明：
--   - 首行的 SET search_path = public 显式指定目标 schema。
--   - 本脚本可重复执行：建索引均为 CREATE INDEX IF NOT EXISTS。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 建索引期间会持有表锁，大表上需要等待窗口；不能用
--     CREATE INDEX CONCURRENTLY（迁移器在单个事务内执行迁移）。
--   - 体积：affected_products 侧约 75MB，vulnerabilities 侧约 50MB。
--   - 前置依赖：affected_products 与 vulnerabilities 表（迁移 0002）。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。

CREATE INDEX IF NOT EXISTS idx_affected_product_vuln
    ON affected_products (product, vendor, vulnerability_id);

CREATE INDEX IF NOT EXISTS idx_vuln_cover
    ON vulnerabilities (id) INCLUDE (cvss_v3_score, published_at, primary_id, status);
