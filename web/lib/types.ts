// REST 接口返回的数据类型定义。
//
// 字段名与后端 internal/api 的 JSON 序列化结果一一对应（snake_case），
// 设计文档 §9 约定前端与后端使用同一套 snake_case 字段名。

/**
 * 当前登录用户（GET /auth/me 的返回体）。
 *
 * 单用户模式下系统只有一个系统用户，没有角色与启用状态的概念。
 */
export interface SessionUser {
  username: string;
  display_name: string;
  must_change_password: boolean;
  otp_enabled: boolean;
  passkey_count: number;
  last_login_at: string | null;
  created_at: string;
}

/** 检索请求体（POST /vulnerabilities/search）。 */
export interface SearchPayload {
  software_name?: string;
  version?: string;
  keyword?: string;
  sort?: string;
  page?: number;
  page_size?: number;
  include_withdrawn?: boolean;
}

/** 单条检索结果。 */
export interface SearchItem {
  primary_id: string;
  title: string;
  severity: string;
  status: string;
  version_match: "exact" | "range" | "unknown" | string;
  source_ids: string[];
  description: string;
  cvss_v3_score: number | null;
  published_at: string | null;
  software: string;
}

/** 检索响应（POST /vulnerabilities/search）。 */
export interface SearchResponse {
  items: SearchItem[];
  total: number;
  page: number;
  page_size: number;
  enhancement_status: "none" | "embedding" | "embedding_rerank" | string;
  degraded: boolean;
  degraded_reason: string;
}

/** 初始化响应（POST /setup）。 */
export interface SetupResponse {
  ok: boolean;
  must_change_password: boolean;
}

/** 数据源同步运行记录（GET /etl/sources 的 recent_run）。 */
export interface ETLRun {
  status: "running" | "ok" | "failed" | string;
  started_at: string;
  finished_at: string | null;
  fetched: number;
  upserted: number;
  failed: number;
  error: string;
}

/** 数据源同步状态（GET /etl/sources 的一项）。 */
export interface ETLSource {
  source: string;
  enabled: boolean;
  last_status: string;
  last_error: string;
  last_started_at: string | null;
  last_success_at: string | null;
  records_total: number;
  running: boolean;
  recent_run: ETLRun | null;
}

/** 数据源列表响应（GET /etl/sources）。 */
export interface ETLSourcesResponse {
  items: ETLSource[];
}

/** 手动触发同步的响应（POST /etl/sources/:name/sync）。 */
export interface ETLSyncAcceptedResponse {
  source: string;
  status: string;
}

/** 向量回填进度（GET /etl/backfill）。 */
export interface BackfillProgressResponse {
  total: number;
  pending: number;
  processing: number;
  done: number;
  failed: number;
  embedded: number;
  model: string;
  dim: number;
  ready: boolean;
}

/** 审计记录（GET /audit-logs 的一项）。 */
export interface AuditLogEntry {
  id: number;
  /** 操作者：系统用户名（单用户模式下固定为 DiTing）或 system。 */
  username: string;
  action: string;
  /** 详情：后端可能返回对象或字符串。 */
  detail: Record<string, unknown> | string;
  ip: string;
  created_at: string;
}

/** 审计日志分页响应（GET /audit-logs）。 */
export interface AuditLogsResponse {
  items: AuditLogEntry[];
  total: number;
  page: number;
  page_size: number;
}

/** MCP 令牌（GET /mcp-tokens 的一项）。 */
export interface MCPToken {
  id: string;
  name: string;
  prefix: string;
  last_used_at?: string;
  revoked_at?: string;
  created_at: string;
  revoked: boolean;
}

/** MCP 令牌列表响应（GET /mcp-tokens）。 */
export interface MCPTokenListResponse {
  items: MCPToken[];
}

/** MCP 令牌创建响应（POST /mcp-tokens），token 是明文，只出现一次。 */
export interface MCPTokenCreatedResponse {
  id: string;
  name: string;
  token: string;
}

/** 系统设置项的值类型。 */
export type SettingsValueType = "string" | "number" | "bool" | "json";

/**
 * 系统设置项（GET /settings 的一项）。
 *
 * 设置项目录由后端给出，前端只按元数据渲染，不硬编码具体项。
 */
export interface SettingsItem {
  key: string;
  /** 展示名称。 */
  name: string;
  /** 说明文案。 */
  description: string;
  /** 所属分组。 */
  group: string;
  value_type: SettingsValueType;
  /** 当前生效值；敏感项不会返回明文。 */
  value: unknown;
  /** 默认值（未配置时的回落口径）。 */
  default_value: unknown;
  /** 是否敏感项：前端不回填原值，留空表示不修改。 */
  is_secret: boolean;
  /** 是否只读：只读项不允许在前端修改。 */
  is_readonly: boolean;
  /** 分组内排序。 */
  sort_order: number;
  /** 敏感项是否已配置。 */
  configured?: boolean;
  /** 敏感值的末尾提示（不足以还原原值）。 */
  hint?: string;
}

/** 系统设置列表响应（GET /settings、PATCH /settings）。 */
export interface SettingsListResponse {
  items: SettingsItem[];
}

/** 连通性测试响应（POST /settings/test）。 */
export interface SettingsTestResponse {
  target: string;
  ok: boolean;
  detail?: string;
  message?: string;
  latency_ms: number;
}

/** 导出字段映射模板（GET /export/templates 的一项）。 */
export interface ExportTemplate {
  id: string;
  name: string;
  format: string;
  field_mapping: Record<string, string> | { target: string; field: string }[];
  created_at: string;
  updated_at: string;
}

/** 导出模板列表响应（GET /export/templates）。 */
export interface ExportTemplatesResponse {
  items: ExportTemplate[];
}

/** 导出模板响应（POST /export/templates）。 */
export interface ExportTemplateResponse {
  template: ExportTemplate;
}

/**
 * 导出可引用的源字段目录（与后端 internal/export 的字段常量一一对应）。
 *
 * 这里只是后端字段的展示名，后端才是权威来源；
 * 新增字段时两边都要改。
 */
export const EXPORT_FIELD_CATALOG: { value: string; label: string }[] = [
  { value: "public_id", label: "公开编号" },
  { value: "primary_id", label: "内部主键编号" },
  { value: "title", label: "标题" },
  { value: "description", label: "描述" },
  { value: "severity", label: "等级" },
  { value: "cvss_v3_score", label: "CVSS v3 分值" },
  { value: "cvss_v4_score", label: "CVSS v4 分值" },
  { value: "published_at", label: "发布时间" },
  { value: "modified_at", label: "修改时间" },
  { value: "status", label: "记录状态" },
  { value: "vuln_type", label: "漏洞类型" },
  { value: "cwe_ids", label: "CWE 编号" },
  { value: "ref_urls", label: "参考链接" },
  { value: "source_ids", label: "来源编号" },
  { value: "cve_id", label: "CVE 编号" },
  { value: "cnnvd_id", label: "CNNVD 编号" },
  { value: "cnvd_id", label: "CNVD 编号" },
  { value: "affected_products", label: "受影响产品" },
];

/** 登录响应（POST /auth/login）。 */
export interface LoginResponse {
  /** 登录成功时为 true。 */
  ok?: boolean;
  /** 需要二次因子验证时为 true；此时尚未下发会话 Cookie。 */
  need_second_factor?: boolean;
  /** 二次因子挑战 ID，配合 challenge_id 提交动态口令或恢复码。 */
  challenge_id?: string;
  /** 可用的二次因子方式：otp / passkey / recovery。 */
  available_factors?: string[];
}

/** 二次因子登录完成响应（POST /auth/login/otp、/auth/login/recovery）。 */
export interface SecondFactorLoginResponse {
  ok: boolean;
}

/** 二次因子状态（GET /profile/factors）。 */
export interface ProfileFactors {
  otp_enabled: boolean;
  otp_confirmed_at: string | null;
  passkey_count: number;
  recovery_codes_remaining: number;
}

/** OTP 绑定响应（POST /profile/otp/setup）。 */
export interface OTPSetupResponse {
  secret: string;
  provisioning_uri: string;
  /** 可选：otpauth:// 直链，便于手工导入验证器。 */
  otpauth_url?: string;
}

/** 恢复码响应（POST /profile/otp/confirm、/profile/recovery/regenerate）。 */
export interface RecoveryCodesResponse {
  recovery_codes: string[];
}

/** 个人资料更新响应（PATCH /profile）。 */
export interface ProfileUpdateResponse {
  user: SessionUser;
}
