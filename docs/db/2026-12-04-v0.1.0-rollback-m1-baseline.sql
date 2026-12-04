-- 回滚脚本：撤销 M1 基线迁移在 public schema 上创建的全部对象。
--
-- 背景：2026-12-04 Task 5（ETL 管线）实现代理在跑 `diting migrate` 做验收时，
--       把 0001–0004 四个迁移执行到了远程库 public schema。经用户确认后回滚，
--       恢复「应用表在 M1 全部完成后一次性执行、且先提交 DDL 摘要给用户审核」的状态。
--
-- 数据影响：这些表均为空表，回滚不丢任何数据。
-- 扩展：pg_trgm 与 vector 在迁移执行前已由用户手动安装在 public，不属于本次回滚范围。
--
-- 用法：在目标库的 public schema 下执行本文件；执行后 `diting migrate` 可重新应用 0001–0004。
SET search_path = public;

DROP TABLE IF EXISTS public.embedding_jobs CASCADE;
DROP TABLE IF EXISTS public.export_templates CASCADE;
DROP TABLE IF EXISTS public.product_aliases CASCADE;
DROP TABLE IF EXISTS public.affected_products CASCADE;
DROP TABLE IF EXISTS public.vulnerability_sources CASCADE;
DROP TABLE IF EXISTS public.vulnerabilities CASCADE;
DROP TABLE IF EXISTS public.sync_state CASCADE;
DROP TABLE IF EXISTS public.sync_runs CASCADE;
DROP TABLE IF EXISTS public.audit_logs CASCADE;
DROP TABLE IF EXISTS public.mcp_tokens CASCADE;
DROP TABLE IF EXISTS public.user_recovery_codes CASCADE;
DROP TABLE IF EXISTS public.user_passkeys CASCADE;
DROP TABLE IF EXISTS public.auth_challenges CASCADE;
DROP TABLE IF EXISTS public.sessions CASCADE;
DROP TABLE IF EXISTS public.users CASCADE;
DROP TABLE IF EXISTS public.system_settings CASCADE;
DROP TABLE IF EXISTS public.schema_migrations CASCADE;
