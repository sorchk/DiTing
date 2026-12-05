-- 迁移 0006：检索覆盖索引（PRD 第 28/73/295 行「纯工程模糊匹配 P95 ≤500ms」）。
--
-- 背景：结构化检索（software_name + version）在真实数据量下 P95 超标。
-- 实测（2026-12-05，真实库：vulnerabilities 65.7 万行 / affected_products 118 万行）：
--   - 无覆盖索引：P50=55ms P95=833ms（FAIL）
--   - 仅 affected_products 侧覆盖索引：P95=468ms（PASS）
--   - 仅 vulnerabilities 侧覆盖索引：P95=750ms（FAIL）
--   - 两个索引同时存在：P50=55ms P95=312ms（PASS）
--
-- 两个索引各解决一半问题，缺一不可：
--
-- 1) idx_affected_product_vuln ON affected_products (product, vendor, vulnerability_id)
--    检索第一步是「候选产品 → 命中的漏洞集合」，这一步要对候选对的
--    受影响产品行去重（几百 MB 级扫描）。原有 idx_affected_product (product, vendor)
--    不含 vulnerability_id，去重时必须回表，Index Only Scan 走不了；
--    补上 vulnerability_id 后整段变成 Index Only Scan + HashAggregate，
--    实测 672ms → 227ms。
--
-- 2) idx_vuln_cover ON vulnerabilities (id) INCLUDE (cvss_v3_score, published_at, primary_id, status)
--    检索第二步是「命中漏洞集合 → 按 cvss 排序取前 20 条」。命中集有两万多条时，
--    planner 会选 Hash Join + Seq Scan on vulnerabilities（整表 65.7 万行）。
--    这个覆盖索引让「按 id 取排序所需的窄列」变成 Index Only Scan，
--    不再回表读 title/description 等宽列；配合检索实现里的两段式查询
--    （先取排序窄列，再按主键回表补齐当前页的宽列）把这一步压到 100ms 上下。
--
-- 之所以不用「(cvss_v3_score DESC, published_at DESC, primary_id) INCLUDE (id, status)」
-- 这种有序覆盖索引：实测 planner 不会选它——命中集是两万多行的等值集合，
-- 有序索引必须扫到足够多的行才能凑够 top-20，早停收益抵不过扫描代价。
--
-- 本文件内容照抄 docs/db 下的升级脚本 DDL。已发布的迁移不得修改，
-- 后续结构调整一律新增迁移文件，否则迁移器会因校验和不一致而报错。
--
-- 幂等性：建索引写成 CREATE INDEX IF NOT EXISTS，与 docs/db 下的升级脚本
-- （手工执行）可以共存。
--
-- 体积：affected_products 侧约 75MB，vulnerabilities 侧约 50MB。
--
-- 依赖：affected_products 与 vulnerabilities 表（迁移 0002）。
--
-- 注意：迁移器在单个事务内执行整个迁移文件，因此这里不能用
-- CREATE INDEX CONCURRENTLY（事务内不支持）。建索引期间会持有表锁，
-- 大表上需要等待窗口。

CREATE INDEX IF NOT EXISTS idx_affected_product_vuln
    ON affected_products (product, vendor, vulnerability_id);

CREATE INDEX IF NOT EXISTS idx_vuln_cover
    ON vulnerabilities (id) INCLUDE (cvss_v3_score, published_at, primary_id, status);
