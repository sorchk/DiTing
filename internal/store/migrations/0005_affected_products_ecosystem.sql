-- 迁移 0005：affected_products 唯一键纳入 ecosystem（设计文档 §6.2 补充）。
--
-- 背景：OSV 的一条 advisory 可能同时影响多个生态下的同名产品（例如
-- GHSA-464c-974j-9xm6 同时含 npm 与 PyPI 的 aws-cdk-lib，版本区间还相同）。
-- 原唯一键 UNIQUE (vulnerability_id, source, vendor, product, version_range_raw)
-- 不含 ecosystem，后写入的一行会覆盖先写入的一行，丢掉生态归属。
--
-- 本迁移把 ecosystem 纳入唯一键，并让它与 vendor 一样成为「永不为 NULL」的空串，
-- 否则 Postgres 视 NULL 互不相等（NVD/cvelistV5 等非 OSV 来源的 ecosystem 为空串），
-- 唯一键会静默失效。
--
-- 本文件内容照抄 docs/db 下的升级脚本 DDL。已发布的迁移不得修改，
-- 后续结构调整一律新增迁移文件，否则迁移器会因校验和不一致而报错。
--
-- 幂等性：先回填 NULL 再改约束；旧约束按「列集合」查找后删除（不写死约束名，
-- 因为 Postgres 自动生成的约束名超过 63 字节会被截断），新约束先删后加，
-- 与 docs/db 下的升级脚本（手工执行）可以共存。
--
-- 依赖：affected_products 表（迁移 0002）。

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
