SET search_path = public;

-- 数据库升级脚本：v0.1.0 漏洞侧表结构
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0002_vulnerabilities.sql 的 DDL 保持一致：
-- 两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
-- 依据：设计文档 §6.2。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-04-v0.1.0-vulnerabilities.sql
--
-- 说明：
--   - 首行的 SET search_path = public 显式指定目标 schema：
--     应用表必须落在 public，避免 search_path 被改写时落错位置。
--   - 本脚本可重复执行：建表/建索引均写成 CREATE ... IF NOT EXISTS。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 依赖 pg_trgm 扩展（迁移 0001 已创建），GIN 模糊索引需要它。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。
--   - 向量三列（embedding / embedding_model / embedded_at）M1 不建，由 M2 迁移
--     按 EMBEDDING_DIM 创建（设计文档 §6.6）。

-- 显式指定 public：扩展对象必须落在固定 schema，
-- 否则在 search_path 被改写时会落到别的 schema 里。
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    primary_id TEXT NOT NULL UNIQUE,          -- 规范 ID：CVE > CNNVD/CNVD > 源自身 ID（GHSA/OSV/AVD）；可变，见 6.4
    vuln_type TEXT,                           -- 归一化类型（优先 CWE 派生，其次源提供）
    cwe_ids TEXT[],
    title TEXT,
    description TEXT,
    severity TEXT CHECK (severity IN ('critical','high','medium','low','unknown')),
    cvss_v3_score NUMERIC(3,1),
    cvss_v3_vector TEXT,
    cvss_v4_score NUMERIC(3,1),
    cvss_v4_vector TEXT,
    published_at TIMESTAMPTZ,
    modified_at TIMESTAMPTZ,
    is_domestic_only BOOLEAN NOT NULL DEFAULT FALSE,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','withdrawn','rejected')),
    ref_urls TEXT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_vuln_sort_cvss ON vulnerabilities (cvss_v3_score DESC NULLS LAST, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_sort_published ON vulnerabilities (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_vuln_type ON vulnerabilities (vuln_type);
CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities (status);
-- idx_vuln_text_trgm 是表达式 GIN 索引：检索查询必须使用与索引定义完全一致的
-- 表达式（coalesce(title,'') || ' ' || coalesce(description,'')）才能命中该索引；
-- 自然写法 title LIKE ... OR description LIKE ... 会退化成 Seq Scan。
-- 检索实现须复用同一表达式。
CREATE INDEX IF NOT EXISTS idx_vuln_text_trgm ON vulnerabilities USING GIN ((coalesce(title,'') || ' ' || coalesce(description,'')) gin_trgm_ops);

CREATE TABLE IF NOT EXISTS vulnerability_sources (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    source TEXT NOT NULL,                     -- cvelistv5 | nvd | osv | cnnvd | cnvd | avd
    source_id TEXT NOT NULL,                  -- 源内 ID：CVE ID / NVD id / GHSA / CNNVD 编号 / AVD 编号
    raw JSONB NOT NULL,                       -- 原始记录，导出与追溯用
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source, source_id)
);
CREATE INDEX IF NOT EXISTS idx_vuln_sources_vuln ON vulnerability_sources(vulnerability_id);
CREATE INDEX IF NOT EXISTS idx_vuln_sources_source_id ON vulnerability_sources(source_id);

CREATE TABLE IF NOT EXISTS affected_products (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    vendor TEXT,                              -- 归一化小写
    product TEXT NOT NULL,                    -- 归一化小写
    product_display TEXT,                     -- 原文展示名
    ecosystem TEXT,                           -- OSV：npm/pypi/go/maven…；NVD 留空
    cpe TEXT,                                 -- 原始 CPE（如有）
    range_kind TEXT NOT NULL DEFAULT 'unknown' CHECK (range_kind IN ('semver','cpe','unknown')),
    version_start TEXT,
    version_start_exclusive BOOLEAN NOT NULL DEFAULT FALSE,
    version_end TEXT,
    version_end_inclusive BOOLEAN NOT NULL DEFAULT FALSE,
    version_exact TEXT,                       -- 精确受影响版本（OSV affected[].versions）
    last_affected TEXT,                       -- 最后一个受影响版本（OSV ranges 的 last_affected 事件），语义为含端点的上界（spec §6.5）
    version_range_raw TEXT NOT NULL,          -- 源原文，展示与回溯用
    UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)
);
CREATE INDEX IF NOT EXISTS idx_affected_product ON affected_products(product, vendor);
CREATE INDEX IF NOT EXISTS idx_affected_product_trgm ON affected_products USING GIN (product gin_trgm_ops);

CREATE TABLE IF NOT EXISTS product_aliases (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    alias_norm TEXT NOT NULL,                 -- 归一化：lower + 去掉空白与分隔符
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    alias_display TEXT,
    source TEXT NOT NULL DEFAULT 'seed',      -- seed | curated | derived_cpe | derived_domestic
    UNIQUE (alias_norm, vendor, product)
);
CREATE INDEX IF NOT EXISTS idx_alias_norm ON product_aliases(alias_norm);
CREATE INDEX IF NOT EXISTS idx_alias_trgm ON product_aliases USING GIN (alias_norm gin_trgm_ops);
