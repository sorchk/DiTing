// REST 接口返回的数据类型定义。
//
// 字段名与后端 internal/api 的 JSON 序列化结果一一对应（snake_case），
// 设计文档 §9 约定前端与后端使用同一套 snake_case 字段名。

/** 当前登录用户（GET /auth/me、POST /auth/login 的返回体）。 */
export interface SessionUser {
  id: string;
  username: string;
  display_name: string;
  email: string;
  role: "admin" | "user";
  is_active: boolean;
  must_change_password: boolean;
  otp_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

/** 用户列表（GET /users）。 */
export interface UserListResponse {
  items: SessionUser[];
}

/** 创建用户请求体（POST /users）。 */
export interface CreateUserPayload {
  username: string;
  password: string;
  display_name?: string;
  email?: string;
  role?: "admin" | "user";
}

/** 修改用户请求体（PATCH /users/{id}）。 */
export interface UpdateUserPayload {
  display_name?: string;
  email?: string;
  role?: "admin" | "user";
  is_active?: boolean;
}

/** 重置密码响应（POST /users/{id}/reset-password）。 */
export interface ResetPasswordResponse {
  temporary_password: string;
  must_change_password: boolean;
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

/** 初始化请求体（POST /setup）。 */
export interface SetupPayload {
  username: string;
  password: string;
  display_name?: string;
  email?: string;
  bootstrap_token?: string;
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
  user_id: string | null;
  username: string;
  mcp_token_id: string | null;
  token_name: string;
  action: string;
  detail: Record<string, unknown>;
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
  creator: string;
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

/** 系统设置项（GET /settings 的一项）。 */
export interface SettingItem {
  key: string;
  label: string;
  group: string;
  type: string;
  description: string;
  read_only: boolean;
  value?: string;
  configured?: boolean;
  hint?: string;
  source?: string;
}

/** 系统设置列表响应（GET /settings）。 */
export interface SettingsResponse {
  items: SettingItem[];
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
  user: SessionUser;
  requires_second_factor: boolean;
  challenge_id?: string;
  available_factors?: string[];
}

/** 二次因子登录完成响应（POST /auth/login/otp、/auth/login/recovery）。 */
export interface SecondFactorLoginResponse {
  user: SessionUser;
  auth_level: string;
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
}

/** 恢复码响应（POST /profile/otp/confirm、/profile/recovery/regenerate）。 */
export interface RecoveryCodesResponse {
  recovery_codes: string[];
}

/** 个人资料更新响应（PATCH /profile）。 */
export interface ProfileUpdateResponse {
  user: SessionUser;
}
