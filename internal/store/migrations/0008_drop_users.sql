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
