SET search_path TO public;

-- 升级脚本：2026-12-06 / v0.8.0 / 删除合规导出模板表
--
-- 背景：v0.8.0 起「合规导出」功能整体下线（导出接口、导出界面、
-- 字段映射模板管理一并移除）。export_templates 表只服务于该功能，
-- 功能下线后不再有写入方与读取方，随之删除。
--
-- 与迁移 internal/store/migrations/0011_drop_export_templates.sql 等价：
-- 两条路径可以任意先后执行，也可以都执行。
--
-- 幂等性：DROP TABLE IF EXISTS，可重复执行。
--
-- 目标 schema 的确定方式与 0008 收尾迁移一致：以 system_settings 反查
-- search_path 中第一个拥有该表的 schema，所有对象名都限定到它，
-- 避免 search_path 含 public 时误伤同名表。

DO $$
DECLARE
    v_schema text;
BEGIN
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

    EXECUTE format('DROP TABLE IF EXISTS %I.export_templates', v_schema);
END $$;
