SET search_path = public;
--
--   v0.6.4 起检索页与 MCP 支持「按数据来源过滤」（nvd / cvelistv5 / osv / avd …）。
--   原有索引只有 idx_vuln_sources_source_id (source_id) 与 idx_vuln_sources_vuln (vulnerability_id)，
--   单独用任何一个都撑不住「来源 × 漏洞」这个等值对：
--     - 只按 source 过滤 → 只能扫全表 81 万行；
--     - 只按 vulnerability_id 过滤 → 每个漏洞都要回表比对 source 字符串。
--
--   idx_vuln_sources_source_vuln ON vulnerability_sources (source, vulnerability_id)
--   把「来源名 + 漏洞 ID」变成一次等值索引探针，检索时形成 Nested Loop Semi Join：
--   外层走 idx_vuln_sort_published 有序扫描取当页，内层逐行探本索引。
--
--   实测（2026-12-06，真实库：vulnerabilities 68 万行 / vulnerability_sources 82 万行）：
--     - 列表查询（按来源取最新 20 条）：1823ms → 49ms；
--     - 总数统计（半连接计数）：2358ms → 1406ms。
--
--   幂等性：建索引写成 CREATE INDEX IF NOT EXISTS，与迁移文件可以共存。
--
--   体积：约 35MB。
--
--   注意：迁移器在单个事务内执行整个迁移文件，因此不能用 CREATE INDEX CONCURRENTLY。
--
--   注意：本迁移一旦发布到目标库就不可再改（迁移器校验 checksum，
--     改动会被判为「已应用迁移被篡改」）。

CREATE INDEX IF NOT EXISTS idx_vuln_sources_source_vuln
    ON vulnerability_sources (source, vulnerability_id);
