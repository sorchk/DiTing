-- 迁移 0011：删除合规导出模板表（export_templates）。
--
-- 背景：v0.8.0 起「合规导出」功能整体下线（CSV/Excel 导出接口、
-- 字段映射模板管理界面、导出模板存储一并移除）。export_templates
-- 只服务于该功能，功能下线后这张表不再有任何写入方与读取方，
-- 留着会成为遗留结构（单用户模式下表里通常只有零星几行历史模板）。
--
-- 依赖：0003_etl_settings.sql 建表、0008_drop_users.sql 摘掉 created_by 外键列。
--
-- 目标 schema 的确定方式沿用 0008 的口径：以 system_settings 反查
-- search_path 中第一个拥有该表的 schema，所有对象名都限定到它，
-- 避免 search_path 含 public 时误伤同名表。
--
-- 幂等性：DROP TABLE IF EXISTS 与 0008 的写法一致，可与 docs/db 下的
-- 升级脚本（手工执行）共存。
--
-- 注意：迁移器在单个事务内执行整个迁移文件。
--
-- 注意：本迁移一旦发布到目标库就不可再改（迁移器校验 checksum，
--   改动会被判为「已应用迁移被篡改」）。

DO $$
DECLARE
    v_schema text;
BEGIN
    -- 定位目标 schema：search_path 中第一个拥有 system_settings 表的 schema。
    SELECT n.nspname INTO v_schema
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = 'system_settings'
      AND c.relkind = 'r'
      AND n.nspname = ANY (current_schemas(false))
    ORDER BY array_position(current_schemas(false), n.nspname)
    LIMIT 1;

    IF v_schema IS NULL THEN
        RAISE NOTICE '当前 search_path 下没有 system_settings 表，跳过删除导出模板表';
        RETURN;
    END IF;

    -- 删除导出模板表。表上的索引与约束随表删除而消失。
    EXECUTE format('DROP TABLE IF EXISTS %I.export_templates', v_schema);
END $$;
