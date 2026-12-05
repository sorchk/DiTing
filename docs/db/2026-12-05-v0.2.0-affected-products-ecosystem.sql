SET search_path = public;

-- 数据库升级脚本：v0.2.0 affected_products 唯一键纳入 ecosystem
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0005_affected_products_ecosystem.sql 的 DDL
-- 保持一致：两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
--
-- 背景：OSV 的一条 advisory 可能同时影响多个生态下的同名产品。实测样本
-- GHSA-464c-974j-9xm6 同时含 npm 与 PyPI 的 aws-cdk-lib，版本区间还相同
-- （>=0 <2.253.0）。原唯一键 UNIQUE (vulnerability_id, source, vendor, product,
-- version_range_raw) 不含 ecosystem，后写入的一行会覆盖先写入的一行，丢掉生态归属。
-- 本脚本把 ecosystem 纳入唯一键。
--
-- 同时把 ecosystem 与 vendor 改为 NOT NULL 空串：Postgres 视 NULL 互不相等，
-- 而非 OSV 来源（NVD/cvelistV5/cnnvd）的 ecosystem 语义上就是「没有生态」，
-- 统一用空串表示，唯一键才能对所有来源生效。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-05-v0.2.0-affected-products-ecosystem.sql
--
-- 说明：
--   - 首行的 SET search_path = public 显式指定目标 schema。
--   - 本脚本可重复执行：先回填 NULL、再改约束；旧约束按「列集合」查找后删除
--     （不写死约束名，因为 Postgres 自动生成的约束名超过 63 字节会被截断），
--     新约束先删后加。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 前置依赖：affected_products 表（迁移 0002）。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。

-- 1) 回填历史 NULL，避免唯一键对 NULL 行失效。
UPDATE affected_products SET ecosystem = '' WHERE ecosystem IS NULL;
UPDATE affected_products SET vendor = '' WHERE vendor IS NULL;

-- 2) ecosystem 与 vendor 改为 NOT NULL 空串默认值。
ALTER TABLE affected_products
    ALTER COLUMN ecosystem SET DEFAULT '',
    ALTER COLUMN ecosystem SET NOT NULL;
ALTER TABLE affected_products
    ALTER COLUMN vendor SET DEFAULT '',
    ALTER COLUMN vendor SET NOT NULL;

-- 3) 删掉旧的五列唯一约束（按列集合查找，不依赖被截断的自动约束名）。
DO $$
DECLARE
    old_constraint TEXT;
BEGIN
    SELECT c.conname INTO old_constraint
    FROM pg_constraint c
    WHERE c.conrelid = 'affected_products'::regclass
      AND c.contype = 'u'
      AND (
            SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM unnest(c.conkey) AS k(attnum)
            JOIN pg_attribute a
              ON a.attrelid = c.conrelid AND a.attnum = k.attnum
          ) = ARRAY['product','source','vendor','version_range_raw','vulnerability_id']::TEXT[];
    IF old_constraint IS NOT NULL THEN
        EXECUTE format('ALTER TABLE affected_products DROP CONSTRAINT %I', old_constraint);
    END IF;
END $$;

-- 4) 换唯一键：纳入 ecosystem。
ALTER TABLE affected_products
    DROP CONSTRAINT IF EXISTS affected_products_uniq;
ALTER TABLE affected_products
    ADD CONSTRAINT affected_products_uniq
    UNIQUE (vulnerability_id, source, vendor, ecosystem, product, version_range_raw);
