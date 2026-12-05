SET search_path TO public;

-- 数据库升级脚本：v0.4.0 单用户模式收尾（删除用户表与用户外键列）
--
-- 依据：AGENTS.md §4「数据库表结构、触发器、视图变更……都要在 docs/db 目录生成
-- 升级用 sql 文件」，文件名格式为「年-月-日-v当前版本号-功能名.sql」。
--
-- 本文件与 Go 迁移 internal/store/migrations/0008_drop_users.sql 的 DDL 保持一致：
-- 两者必须同步修改，已发布的迁移文件不得改动（迁移器按校验和校验）。
--
-- 背景：谛听改为单用户模式（登录只需密码），认证状态不再由 users 表承载，
-- 而是以 auth.* 键写入 system_settings。扩容阶段（迁移 0007）只做加法，
-- 旧版二进制仍可在执行后的库上正常运行；本脚本是**收尾阶段**，
-- 彻底删除 users / user_passkeys / user_recovery_codes 三张表，
-- 以及 auth_challenges.user_id / mcp_tokens.created_by /
-- export_templates.created_by / system_settings.updated_by 四列。
--
-- sessions.user_id 与 audit_logs.user_id 两列**保留**（只摘掉指向 users 的外键约束）：
-- 历史迁移 0001 在这两列上建了索引，而 0001 已发布、按校验和校验不可修改；
-- 删列会让「先执行本脚本、再运行 diting migrate」时迁移器重放 0001 失败。
-- 这两列在单用户模式下恒为 NULL，等价于废弃字段，等基线重写时一并删除。
--
-- ⚠️ 破坏性变更：执行前请确认：
--   1. 已先执行 docs/db/2026-12-05-v0.4.0-single-user-settings.sql（迁移 0007），
--      否则 users 里的数据不会被搬进 system_settings，删除即丢失；
--   2. 应用代码已升级到 v0.4.0（不再读写这些表与列）。
--
-- 执行方式（由用户审核后手工执行）：
--   psql "postgres://diting:<口令>@127.0.0.1:5436/diting" \
--        -f docs/db/2026-12-05-v0.4.0-drop-users.sql
--
-- 说明：
--   - 首行的 SET search_path TO public 显式指定目标 schema。
--   - 本脚本可重复执行：删列、删表、删约束一律 IF EXISTS。
--   - 目标 schema 由 system_settings 表反查得出（见脚本正文），
--     不依赖 search_path 兜底，避免误伤 public schema 下的同名表。
--   - schema_migrations 由迁移器自行维护（internal/store/migrate.go），本脚本不写。
--   - 回滚脚本：docs/db/2026-12-05-v0.4.0-drop-users-rollback.sql
--     （Task 9 产出；只能还原单个用户，不能还原多用户历史）。

-- 0008_drop_users.sql
-- 单用户模式收尾：删除用户相关表与彻底无用的用户外键列。
--
-- 前置条件：0007_single_user_settings.sql 已把 users / user_passkeys / user_recovery_codes
-- 的数据搬进 system_settings 的 auth.* 键；应用代码已不再读写这些表与列。
--
-- 目标 schema 的确定方式：
--   本迁移必须作用在「承载 system_settings 的那个 schema」上，而不是靠 search_path 兜底。
--   原因：`DROP TABLE IF EXISTS users` 这类语句在目标 schema 里没有同名表时，
--   会沿 search_path 继续往后找，可能误伤 public schema 下的同名表
--   （测试库的 search_path 含 public，手工执行脚本时也可能命中生产表）。
--   因此这里先用 system_settings 反查 schema，再对所有对象名做限定。
--
-- 保留 sessions.user_id 与 audit_logs.user_id 两列：
--   历史迁移 0001 在这两列上建了索引（idx_sessions_user、idx_audit_logs_user_time），
--   而 0001 已发布、迁移器按校验和校验，不允许修改（改了会导致 checksum 不一致而拒绝启动）。
--   升级脚本先执行、迁移器再重放 0001 的场景下，删掉这两列会让 0001 的
--   CREATE INDEX 失败（column "user_id" does not exist）。
--   这两列在单用户模式下恒为 NULL，等价于废弃字段；等基线重写时一并删除。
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
        RAISE NOTICE '当前 search_path 下没有 system_settings 表，跳过收尾迁移';
        RETURN;
    END IF;

    -- 1) 删除彻底无用的用户外键列（列删掉，对应的外键约束随之消失）。
    EXECUTE format('ALTER TABLE IF EXISTS %I.auth_challenges DROP COLUMN IF EXISTS user_id', v_schema);
    EXECUTE format('ALTER TABLE IF EXISTS %I.mcp_tokens DROP COLUMN IF EXISTS created_by', v_schema);
    EXECUTE format('ALTER TABLE IF EXISTS %I.export_templates DROP COLUMN IF EXISTS created_by', v_schema);
    EXECUTE format('ALTER TABLE IF EXISTS %I.system_settings DROP COLUMN IF EXISTS updated_by', v_schema);

    -- 2) 摘掉 sessions / audit_logs 上指向 users 的外键约束，但保留列本身。
    --    列名与索引的关系见文件头说明：0001 在这两列上建过索引，不能删列。
    EXECUTE format('ALTER TABLE IF EXISTS %I.sessions DROP CONSTRAINT IF EXISTS sessions_user_id_fkey', v_schema);
    EXECUTE format('ALTER TABLE IF EXISTS %I.audit_logs DROP CONSTRAINT IF EXISTS audit_logs_user_id_fkey', v_schema);

    -- 3) 删除用户相关表。user_passkeys / user_recovery_codes 指向 users 的外键
    --    随表删除而消失，users 因此不再有依赖，可以安全删除。
    EXECUTE format('DROP TABLE IF EXISTS %I.user_passkeys', v_schema);
    EXECUTE format('DROP TABLE IF EXISTS %I.user_recovery_codes', v_schema);
    EXECUTE format('DROP TABLE IF EXISTS %I.users', v_schema);
END $$;
