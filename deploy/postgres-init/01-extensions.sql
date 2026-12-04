-- 初始化脚本：容器首次启动（数据目录为空）时由 PostgreSQL 官方镜像自动执行。
--
-- 用途：把 vector、pg_trgm 扩展装到 public schema，
-- 保证新实例起来即可被迁移与应用使用，不必等第一次迁移再补。
--
-- 注意：已有数据目录的实例不会重跑本脚本，需要手动执行一次。
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;
