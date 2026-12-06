// REST 接口返回的数据类型定义。
//
// 字段名与后端 internal/api 的 JSON 序列化结果一一对应（snake_case），
// 设计文档 §9 约定前端与后端使用同一套 snake_case 字段名。

import type { PasskeyAssertionOptions, PasskeyCreationOptions } from "@/lib/passkey";

// WebAuthn 选项类型定义在 lib/passkey，这里转出去方便统一引用。
export type { PasskeyAssertionOptions, PasskeyCreationOptions };

/**
 * 当前登录用户（GET /auth/me 的返回体）。
 *
 * 单用户模式：系统只有一个身份，没有 id / email / role / is_active，
 * 账号信息与 MFA 状态都来自 system_settings 的 auth.* 键。
 */
export interface SessionUser {
  username: string;
  display_name: string;
  must_change_password: boolean;
  otp_enabled: boolean;
  passkey_count: number;
  last_login_at: string | null;
  created_at: string | null;
}

/** 登录响应（POST /auth/login）。 */
export interface LoginResponse {
  ok?: boolean;
  username?: string;
  /** 为真表示需要二次因子认证，此时尚未建立会话。 */
  need_second_factor?: boolean;
  challenge_id?: string;
  available_factors?: string[];
}

/** 初始化响应（POST /setup）。 */
export interface SetupResponse {
  ok: boolean;
  username: string;
  must_change_password: boolean;
}

/** 设置项的值类型，与后端 system_settings.value_type 的 CHECK 约束一致。 */
/** 检索请求体（POST /vulnerabilities/search）。 */
export interface SearchPayload {
  software_name?: string;
  version?: string;
  keyword?: string;
  /** 漏洞 ID 精准查询（CVE-/CNNVD-/CNVD-/GHSA- 等）。 */
  id?: string;
  /** 数据来源（nvd / cvelistv5 / osv / avd 等）。 */
  source?: string;
  sort?: string;
  page?: number;
  page_size?: number;
  include_withdrawn?: boolean;
}

/** 单条检索结果。 */
/** 漏洞在某来源下的记录（来源名 + 源内编号），用于钻取到来源详情页。 */
export interface SearchSource {
  source: string;
  source_id: string;
}

export interface SearchItem {
  primary_id: string;
  title: string;
  severity: string;
  status: string;
  version_match: "exact" | "range" | "unknown" | string;
  source_ids: string[];
  /** 各来源的编号明细（含来源名），可钻取到来源详情页。 */
  sources: SearchSource[];
  /** 各来源给出的详情页 / 参考链接。 */
  ref_urls: string[];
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
  password: string;
  display_name?: string;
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
  /** 是否支持同步通道（界面据此显示「同步」按钮）。 */
  syncable: boolean;
  /** 是否支持文件导入通道（界面据此显示「导入」按钮）。 */
  importable: boolean;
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

/** 单个文件的导入结果（POST /etl/sources/:name/import 的一项）。 */
export interface ETLImportFileResult {
  /** 文件名。 */
  file: string;
  /** 解析出的漏洞条数。 */
  total: number;
  /** 新增入库条数。 */
  inserted: number;
  /** 幂等更新条数。 */
  updated: number;
  /** 失败条数。 */
  failed: number;
  /** 该文件的失败原因（成功时为空）。 */
  error: string;
}

/** 文件导入的响应（POST /etl/sources/:name/import）。 */
export interface ETLImportResponse {
  source: string;
  files: ETLImportFileResult[];
  total: number;
  inserted: number;
  updated: number;
  failed: number;
}

/** 单条漏洞明细（GET /etl/sources/:name/records 的一项）。 */
export interface ETLSourceRecord {
  /** 漏洞规范编号（如 CVE-2024-1234）。 */
  primary_id: string;
  /** 来源自己的编号（如 GHSA-xxxx）。 */
  source_id: string;
  /** 漏洞名称。 */
  title: string;
  /** 危害等级。 */
  severity: string;
  /** 漏洞状态。 */
  status: string;
  /** 发布时间（可能为空）。 */
  published_at: string | null;
  /** 最后修改时间（可能为空）。 */
  modified_at: string | null;
}

/** 数据源已入库明细（GET /etl/sources/:name/records）。 */
export interface ETLSourceRecordsResponse {
  /** 当前页的明细。 */
  items: ETLSourceRecord[];
  /** 明细总条数（受关键字过滤影响）。 */
  total: number;
  /** 当前页码，从 1 开始。 */
  page: number;
  /** 每页条数。 */
  page_size: number;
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
  /** MCP 端点完整地址，用于拼出客户端配置片段。 */
  mcp_url?: string;
}

/**
 * MCP 工具定义（GET /mcp/tools 的一项）。
 *
 * input_schema / output_schema 是 JSON Schema 片段，
 * 页面据此动态渲染参数表单，所以类型用宽松的 Record<string, unknown>。
 */
export interface MCPToolDefinition {
  name: string;
  title: string;
  description: string;
  input_schema: Record<string, unknown>;
  output_schema?: Record<string, unknown>;
  read_only: boolean;
}

/** MCP 工具清单响应（GET /mcp/tools）。 */
export interface MCPToolListResponse {
  items: MCPToolDefinition[];
}

/**
 * MCP 工具自测响应（POST /mcp/tools/test）。
 *
 * ok 表示调用过程没出错；is_error 表示工具级失败（例如查不到漏洞），
 * 此时 HTTP 仍是 200，页面按失败展示但保留工具返回的文案。
 */
export interface MCPToolTestResponse {
  name: string;
  ok: boolean;
  is_error: boolean;
  text: string;
  structured?: unknown;
  duration_ms: number;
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

/**
 * 二次因子登录完成响应（POST /auth/login/otp、/auth/login/recovery）。
 *
 * 单用户模式：会话建立后前端统一再取一次 GET /auth/me 拿用户信息，
 * 这里只回显用户名与实际使用的认证级别。
 */
export interface SecondFactorLoginResponse {
  ok: boolean;
  username: string;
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
  ok: boolean;
  username: string;
}

/**
 * Passkey 可用性（GET /auth/passkey/status）。
 *
 * available 为 false 时通常是用 IP 访问：浏览器要求 WebAuthn 的
 * 依赖方 ID 必须是域名。
 */
export interface PasskeyStatus {
  available: boolean;
  rp_id: string;
  reason?: string;
}

/** Passkey 凭据视图（GET /profile/passkeys 的一项）。 */
export interface PasskeyCredentialView {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
  transports: string[];
  aaguid: string;
  backup_eligible: boolean;
  backup_state: boolean;
}

/** Passkey 凭据列表响应（GET /profile/passkeys）。 */
export interface PasskeyListResponse {
  passkeys: PasskeyCredentialView[];
}

/**
 * Passkey 挑战响应（POST /profile/passkeys/options、/profile/passkeys/reauth、
 * /auth/login/passkey/options）。
 *
 * public_key 就是 WebAuthn 的选项对象，前端交给 navigator.credentials 即可。
 */
export interface PasskeyOptionsResponse {
  challenge_id: string;
  public_key: PasskeyCreationOptions | PasskeyAssertionOptions;
}

/** Passkey 注册结果（POST /profile/passkeys/verify）。 */
export interface PasskeyRegisterResponse {
  ok: boolean;
  passkey: PasskeyCredentialView;
}

