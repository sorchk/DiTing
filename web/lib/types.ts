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
