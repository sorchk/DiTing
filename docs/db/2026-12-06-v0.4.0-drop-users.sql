SET search_path = public;

-- 0010_drop_users.sql
-- 单用户模式收尾：删除全部指向 users 的外键列，并删除用户相关表。
--
-- 前置条件：0009 已把 users / user_passkeys / user_recovery_codes 的数据搬进 system_settings，
-- 且应用代码已不再读写这些表与列。
--
-- 为什么是 0010 而不是计划里写的 0007：
--   仓库里 0006/0007/0008 已被「检索覆盖索引 / 向量列 / 向量退避」占用，
--   迁移号不能重复，因此顺延为 0010。

ALTER TABLE sessions         DROP COLUMN IF EXISTS user_id;
ALTER TABLE auth_challenges  DROP COLUMN IF EXISTS user_id;
ALTER TABLE mcp_tokens       DROP COLUMN IF EXISTS created_by;
ALTER TABLE export_templates DROP COLUMN IF EXISTS created_by;
ALTER TABLE system_settings  DROP COLUMN IF EXISTS updated_by;
ALTER TABLE audit_logs       DROP COLUMN IF EXISTS user_id;

DROP TABLE IF EXISTS user_passkeys;
DROP TABLE IF EXISTS user_recovery_codes;
DROP TABLE IF EXISTS users;

-- 说明：idx_sessions_user、idx_audit_logs_user_time 这两个索引随列删除自动消失，
-- 不需要额外语句；用户表上的其它外键（mcp_tokens.created_by、export_templates.created_by、
-- system_settings.updated_by）也在上面随列一起删除。
