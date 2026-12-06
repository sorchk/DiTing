-- 迁移 0009：为全部表与字段补充中文注释（COMMENT）。
--
-- 背景：
--   表结构从 0001 演进到 0008 之后，DDL 里只有零散的行内注释，
--   数据库自身（obj_description / col_description）没有任何说明。
--   用 psql \d+ 看库、或用 information_schema 查列时，只能看到字段名，
--   看不到「这一列是什么口径、取值范围、有什么约定」，只能回仓库读 DDL 与 Go 代码。
--   本迁移把这些口径固化成数据库注释：表注释说明表的职责，
--   字段注释说明字段的语义、取值范围与关键约定。
--
-- 幂等性：COMMENT ON 天然幂等（重复执行只是覆盖注释），
--   可与 docs/db 下的升级脚本（手工执行）共存。
--
-- 健壮性：
--   - 目标 schema 的确定方式沿用 0008 的口径：以 system_settings 反查
--     search_path 中第一个拥有该表的 schema，所有对象名都限定到它，
--     避免 search_path 含 public 时误伤同名表；
--   - 字段注释逐列判断存在性后再生效：不同部署库的列集合可能有出入
--     （例如手工执行过基线脚本的库已删掉 sessions.user_id / audit_logs.user_id），
--     列不存在时跳过，而不是让整个迁移失败；
--   - 表注释同理，表不存在时跳过。
--
-- 依赖：0001～0008 建出的全部表。
--
-- 注意：迁移器在单个事务内执行整个迁移文件。
--
-- 注意：本迁移一旦发布到目标库就不可再改（迁移器校验 checksum，
--   改动会被判为「已应用迁移被篡改」）。此后新增表或字段需要另开迁移补注释。

DO $$
DECLARE
    -- v_schema 是本次要加注释的目标 schema。
    v_schema TEXT;
    -- v_docs 是「表名 → (字段名 → 注释)」的注释字典。
    -- 表自身的注释放在特殊键 __table__ 下。
    v_docs JSONB := $json$
{
  "schema_migrations": {
    "__table__": "迁移记录表：记录已应用的迁移版本、文件校验和与应用时间",
    "version": "迁移版本号（文件名去掉 .sql 的部分，例如 0001_auth）",
    "checksum": "迁移文件内容的 SHA-256 十六进制校验和，用于发现已发布迁移被改动",
    "applied_at": "该迁移成功应用的时间"
  },
  "sessions": {
    "__table__": "会话表：保存浏览器登录会话，服务端据此判定登录态",
    "id": "会话主键（UUID）",
    "user_id": "历史用户 ID：单用户模式下恒为 NULL 的废弃字段（迁移 0001 的索引依赖该列，故保留）",
    "token_hash": "会话 Cookie 明文的 SHA-256 十六进制摘要（不存明文）",
    "auth_level": "登录方式：password / password+otp / password+passkey / passkey / recovery",
    "ip": "建立会话时的客户端 IP（INET）",
    "user_agent": "建立会话时的客户端 User-Agent",
    "created_at": "会话创建时间",
    "last_seen_at": "会话最后一次被使用（刷新）的时间",
    "expires_at": "会话过期时间，过期后需重新登录",
    "revoked_at": "会话被主动注销的时间；非空表示已失效"
  },
  "auth_challenges": {
    "__table__": "二次因子与 WebAuthn 挑战表：保存登录/注册流程中的短期挑战与状态",
    "id": "挑战主键（UUID）",
    "kind": "挑战类型：login_otp / login_passkey / login_recovery / passkey_register / passkey_delete / passkey_reauth",
    "challenge": "WebAuthn 挑战字节串；非 WebAuthn 流程为 NULL",
    "state": "挑战附带的流程状态 JSON（例如待删除的 Passkey 凭据 ID、已验证的第一因子挑战 ID）",
    "ip": "签发挑战时的客户端 IP（INET）",
    "created_at": "挑战签发时间",
    "expires_at": "挑战过期时间",
    "consumed_at": "挑战被消费（使用）的时间；非空表示已失效，不可重放"
  },
  "mcp_tokens": {
    "__table__": "MCP 令牌表：管理外部 AI 客户端访问 /mcp 端点所用的静态命名 Bearer 令牌",
    "id": "令牌主键（UUID）",
    "name": "令牌名称（界面展示用）",
    "token_prefix": "令牌明文前 8 位，仅用于界面识别",
    "token_hash": "令牌明文的 SHA-256 十六进制摘要（不存明文）",
    "expires_at": "令牌过期时间；NULL 表示长期有效",
    "last_used_at": "令牌最后一次被使用的时间",
    "revoked_at": "令牌被吊销的时间；非空表示已失效",
    "created_at": "令牌创建时间"
  },
  "audit_logs": {
    "__table__": "审计日志表：只读记录登录、设置变更、令牌操作、同步与导出等关键动作",
    "id": "审计日志自增主键",
    "mcp_token_id": "触发该记录的 MCP 令牌 ID；系统自身触发的动作为 NULL",
    "action": "审计动作名，例如 auth.login / settings.update / mcp.tool_call / etl.sync_start",
    "detail": "动作详情 JSON（键值对形式，含义随 action 而定）",
    "ip": "触发动作的客户端 IP（INET）",
    "created_at": "记录写入时间",
    "username": "操作者名称；系统自身触发的动作记为 system",
    "user_id": "历史用户 ID：单用户模式下恒为 NULL 的废弃字段（迁移 0001 的索引依赖该列，故保留）"
  },
  "vulnerabilities": {
    "__table__": "漏洞主表：保存多源归一化合并后的漏洞记录",
    "id": "主键（UUID）",
    "primary_id": "规范 ID：回退链 CVE > CNNVD/CNVD > 源自身 ID（GHSA/OSV/AVD）；合并结果变化时随之改变",
    "vuln_type": "归一化漏洞类型（优先由 CWE 派生，其次取来源提供的类型）",
    "cwe_ids": "CWE 编号集合",
    "title": "漏洞标题",
    "description": "漏洞描述正文",
    "severity": "严重等级：critical / high / medium / low / unknown",
    "cvss_v3_score": "CVSS v3 基础分（0.0～10.0）；来源未给出时为 NULL",
    "cvss_v3_vector": "CVSS v3 向量串",
    "cvss_v4_score": "CVSS v4 基础分（0.0～10.0）；来源未给出时为 NULL",
    "cvss_v4_vector": "CVSS v4 向量串",
    "published_at": "漏洞首次发布时间",
    "modified_at": "漏洞最后修改时间",
    "is_domestic_only": "是否为国内源专属漏洞（来自国内源且无任何 CVE 关联）",
    "status": "生效状态：active / withdrawn / rejected",
    "ref_urls": "参考链接集合",
    "created_at": "记录入库时间",
    "updated_at": "记录最后更新时间",
    "embedding": "语义检索向量（pgvector，维度 1024，与 embedding.dim 一致）；未向量化时为 NULL",
    "embedding_model": "生成该向量所用的向量模型名",
    "embedded_at": "向量生成时间；非空表示该记录已完成向量化"
  },
  "vulnerability_sources": {
    "__table__": "漏洞来源记录表：保存每条漏洞在各数据源中的原始记录与归一化快照",
    "id": "主键（UUID）",
    "vulnerability_id": "所属漏洞 ID（vulnerabilities.id）",
    "source": "来源标识：cvelistv5 / nvd / osv / cnnvd / cnvd / avd",
    "source_id": "源内 ID：CVE ID / NVD id / GHSA / CNNVD 编号 / AVD 编号",
    "raw": "源原始记录 JSON，用于导出与追溯",
    "fetched_at": "该记录的抓取时间",
    "normalized": "归一化后的快照 JSON（含 version 字段标识快照格式版本）；入库层据此重建记录，不再重新解析 raw"
  },
  "affected_products": {
    "__table__": "受影响产品表：保存漏洞影响的产品与版本区间，是版本判定与结构化检索的基础数据",
    "id": "主键（UUID）",
    "vulnerability_id": "所属漏洞 ID（vulnerabilities.id）",
    "source": "来源标识：cvelistv5 / nvd / osv / cnnvd / cnvd / avd",
    "vendor": "归一化厂商名（小写）；来源不提供时为空串（该列参与唯一键，不得写 NULL）",
    "product": "归一化产品名（小写）",
    "product_display": "产品原始展示名",
    "ecosystem": "生态归属（OSV：npm / pypi / go / maven…；非 OSV 来源为空串）",
    "cpe": "原始 CPE 串（如有）",
    "range_kind": "版本区间语义：semver / cpe / unknown（unknown 表示不做版本过滤）",
    "version_start": "版本区间起始版本",
    "version_start_exclusive": "起始版本是否不含（true 表示不含该版本）",
    "version_end": "版本区间结束版本",
    "version_end_inclusive": "结束版本是否含（true 表示含该版本）",
    "version_exact": "精确受影响版本",
    "last_affected": "最后一个受影响版本；语义为含端点的上界，与 version_end 并存时取更严格者",
    "version_range_raw": "源原文版本区间，用于展示与回溯，并参与唯一键"
  },
  "product_aliases": {
    "__table__": "产品别名表：把用户可能输入的产品写法映射到归一化后的厂商与产品",
    "id": "主键（UUID）",
    "alias_norm": "归一化别名（小写并去掉空白与分隔符，保留 + 与 #）",
    "vendor": "归一化厂商名（小写）",
    "product": "归一化产品名（小写）",
    "alias_display": "别名的原始展示名（保留来源原文写法）",
    "source": "别名来源：seed / curated / derived_cpe / derived_domestic"
  },
  "sync_state": {
    "__table__": "同步状态表：记录每个数据源的增量游标与最近一次同步结果",
    "source": "来源标识（主键）：cvelistv5 / nvd / osv / cnnvd / cnvd / avd",
    "cursor": "增量游标 JSON（etag / last_modified / 分页 token 等）",
    "last_started_at": "最近一次同步的开始时间",
    "last_success_at": "最近一次同步成功的时间",
    "last_status": "最近一次同步的结果：ok / failed / skipped",
    "last_error": "最近一次同步失败的原因",
    "records_total": "该来源累计入库的漏洞记录数"
  },
  "sync_runs": {
    "__table__": "同步批次记录表：记录每一次同步执行的起止时间与处理量",
    "id": "自增主键",
    "source": "来源标识",
    "started_at": "本批次的开始时间",
    "finished_at": "本批次的结束时间；尚未结束时为 NULL",
    "status": "批次状态：running / ok / failed",
    "fetched": "本批次抓取的记录数",
    "upserted": "本批次写入或更新的记录数",
    "failed": "本批次处理失败的记录数",
    "error": "批次级失败原因"
  },
  "embedding_jobs": {
    "__table__": "向量任务队列表：记录待向量化与正在向量化的漏洞",
    "id": "自增主键",
    "vulnerability_id": "目标漏洞 ID（vulnerabilities.id）；同一漏洞只保留一条任务",
    "status": "任务状态：pending / processing / done / failed",
    "attempts": "已尝试次数",
    "last_error": "最近一次失败的原因",
    "created_at": "任务创建时间",
    "updated_at": "任务最后更新时间",
    "available_at": "下次可见（可被领取）时间；NULL 表示立即可领取，退避期间跳过该任务"
  },
  "embedding_meta": {
    "__table__": "向量元数据表：记录向量维度与模型口径，供启动时一致性校验",
    "key": "元数据键：dim（向量维度）/ model（向量模型）",
    "value": "元数据值",
    "updated_at": "记录最后更新时间"
  },
  "export_templates": {
    "__table__": "导出模板表：保存合规导出的字段映射模板",
    "id": "主键（UUID）",
    "name": "模板名称（唯一）",
    "format": "导出格式：csv / xlsx",
    "field_mapping": "字段映射 JSON（目标列名 → 源字段路径）",
    "created_at": "模板创建时间",
    "updated_at": "模板最后更新时间"
  },
  "system_settings": {
    "__table__": "系统设置表：以 KV 形式存放系统设置与单用户模式下的认证状态",
    "key": "设置项键名，例如 embedding.base_url、auth.password_hash",
    "value": "设置值（JSONB）；is_secret 为 true 时为 AES-GCM 密文（base64），密钥复用 OTP_ENCRYPTION_KEY",
    "is_secret": "是否为敏感项（敏感项不回显明文，界面只显示是否已配置）",
    "updated_at": "该项的最后更新时间",
    "name": "设置项显示名",
    "value_type": "值类型：string / number / bool / json",
    "default_value": "默认值（JSONB）；未配置时按该值生效",
    "description": "设置项说明（界面提示文案）",
    "group_name": "分组名：auth / embedding / rerank / ai / etl / system",
    "is_readonly": "是否只读（只读项不允许在设置页直接修改）",
    "sort_order": "同组内的排序号，越小越靠前"
  }
}
$json$;
    v_tbl RECORD;
    v_col RECORD;
    v_tbl_name TEXT;
    v_col_name TEXT;
    v_comment TEXT;
BEGIN
    -- 1) 定位目标 schema：以 system_settings 反查 search_path 中第一个拥有它的 schema。
    --    与 0008 同口径，避免 search_path 含 public 时误伤同名表。
    SELECT n.nspname INTO v_schema
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relname = 'system_settings'
      AND c.relkind = 'r'
      AND n.nspname = ANY (current_schemas(false))
    ORDER BY array_position(current_schemas(false), n.nspname)
    LIMIT 1;

    -- 2) 找不到 system_settings 时退到 search_path 首个有效 schema。
    IF v_schema IS NULL THEN
        SELECT s.nspname INTO v_schema
        FROM (SELECT unnest(current_schemas(false)) AS nspname) s
        WHERE s.nspname NOT IN ('pg_catalog', 'information_schema')
        LIMIT 1;
    END IF;

    IF v_schema IS NULL THEN
        RAISE NOTICE '当前 search_path 下没有可用 schema，跳过表注释迁移';
        RETURN;
    END IF;

    -- 3) 逐表逐列写入注释。
    FOR v_tbl IN SELECT key AS tbl, value AS obj FROM jsonb_each(v_docs) LOOP
        v_tbl_name := v_tbl.tbl;

        -- 表不存在时跳过（不同部署库的表集合可能不同）。
        IF to_regclass(format('%I.%I', v_schema, v_tbl_name)) IS NULL THEN
            CONTINUE;
        END IF;

        -- 表注释：放在特殊键 __table__ 下。
        v_comment := v_tbl.obj ->> '__table__';
        IF v_comment IS NOT NULL THEN
            EXECUTE format('COMMENT ON TABLE %I.%I IS %L', v_schema, v_tbl_name, v_comment);
        END IF;

        -- 字段注释：逐列判断存在性后再生效。
        FOR v_col IN
            SELECT key AS col, value AS txt
            FROM jsonb_each(v_tbl.obj)
            WHERE key <> '__table__'
        LOOP
            v_col_name := v_col.col;
            IF NOT EXISTS (
                SELECT 1
                FROM pg_attribute a
                JOIN pg_class c ON c.oid = a.attrelid
                JOIN pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = v_schema
                  AND c.relname = v_tbl_name
                  AND a.attname = v_col_name
                  AND a.attnum > 0
                  AND NOT a.attisdropped
            ) THEN
                CONTINUE;
            END IF;
            EXECUTE format('COMMENT ON COLUMN %I.%I.%I IS %L',
                           v_schema, v_tbl_name, v_col_name, v_col.txt);
        END LOOP;
    END LOOP;
END $$;
