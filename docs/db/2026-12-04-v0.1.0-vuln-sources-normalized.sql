SET search_path = public;

-- 数据库升级脚本：v0.1.0 vulnerability_sources 归一化快照列
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0004_vuln_sources_normalized.sql 的 DDL 保持一致：
-- 两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
-- 依据：设计文档 §6.4（多源合并与记录生命周期）——
--   normalized 存放来源记录归一化之后的快照 JSON（显式结构体，带 version 字段），
--   与 raw（来源原文）并列：raw 用于导出与追溯，normalized 用于合并与回放。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-04-v0.1.0-vuln-sources-normalized.sql
--
-- 说明：
--   - 首行的 SET search_path = public 显式指定目标 schema：
--     应用表必须落在 public，避免 search_path 被改写时落错位置。
--   - 本脚本可重复执行：加列写成 ADD COLUMN IF NOT EXISTS。
--   - 本脚本与 `diting migrate` 可共存——手工执行后迁移器会重放同一份 DDL，
--     但因幂等写法不会报错，最终由迁移器补记 schema_migrations。
--   - 前置依赖：vulnerabilities / vulnerability_sources 表（迁移 0002），
--     请先执行 2026-12-04-v0.1.0-init-schema.sql 与
--     2026-12-04-v0.1.0-vulnerabilities.sql。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。

ALTER TABLE vulnerability_sources
    ADD COLUMN IF NOT EXISTS normalized JSONB NOT NULL DEFAULT '{}'::jsonb;
