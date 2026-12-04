-- 迁移 0004：vulnerability_sources 增加归一化快照列（设计文档 §6.4）。
--
-- normalized 存放来源记录归一化之后的快照 JSON（显式结构体，带 version 字段标识快照格式版本），
-- 与 raw（来源原文）并列：raw 用于导出与追溯，normalized 用于后续合并与回放，
-- 入库层据此重建来源记录，不再重新解析 raw。
--
-- 本文件内容照抄 docs/db 下的升级脚本 DDL。已发布的迁移不得修改，
-- 后续结构调整一律新增迁移文件，否则迁移器会因校验和不一致而报错。
--
-- 幂等性：ADD COLUMN IF NOT EXISTS，与 docs/db 下的升级脚本（手工执行）可以共存。
--
-- 依赖：vulnerability_sources 表（迁移 0002）。

ALTER TABLE vulnerability_sources
    ADD COLUMN IF NOT EXISTS normalized JSONB NOT NULL DEFAULT '{}'::jsonb;
