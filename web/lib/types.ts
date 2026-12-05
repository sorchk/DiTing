// REST 接口返回的数据类型定义。
//
// 字段名与后端 internal/api 的 JSON 序列化结果一一对应（snake_case），
// 设计文档 §9 约定前端与后端使用同一套 snake_case 字段名。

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
export type SettingsValueType = "string" | "number" | "bool" | "json";

/**
 * 系统设置项（GET /settings 的元素）。
 *
 * 设置页按元数据自动渲染，不硬编码字段：
 * value_type 决定控件类型，is_secret 决定是否脱敏，is_readonly 决定是否禁用。
 */
export interface SettingsItem {
  key: string;
  name: string;
  description: string;
  group: string;
  value_type: SettingsValueType;
  value: unknown;
  default_value: unknown;
  is_secret: boolean;
  is_readonly: boolean;
  sort_order: number;
  /** 仅敏感项：是否已配置（值不是 JSON null）。 */
  configured?: boolean;
  /** 仅敏感项：末尾若干位的脱敏提示。 */
  hint?: string;
}

/** 系统设置列表响应（GET /settings）。 */
export interface SettingsListResponse {
  items: SettingsItem[];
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
  password: string;
  display_name?: string;
  bootstrap_token?: string;
}
