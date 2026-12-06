// REST 客户端封装。
//
// 设计文档 §9：统一前缀 /api/v1，鉴权用 session cookie，写操作要求 CSRF 头。
// 后端 internal/api 的 csrfGuard 要求写操作同时带：
//   1. 请求头 X-DiTing-Request: 1；
//   2. Origin 或 Referer 指向 PUBLIC_ORIGIN（同源部署时浏览器会自动带 Origin）。
// 前端静态资源与接口同源（Go 单端口托管），因此 cookie 可以带上、Origin 天然匹配。

/** REST 接口统一前缀。 */
export const API_PREFIX = "/api/v1";

/** CSRF 自定义请求头（后端 internal/api/csrfHeaderName）。 */
const CSRF_HEADER = "X-DiTing-Request";

/** 写操作需要携带 CSRF 头的方法集合。 */
const WRITE_METHODS = new Set(["POST", "PATCH", "PUT", "DELETE"]);

/** 后端统一错误体。 */
interface ApiErrorBody {
  error?: {
    code?: string;
    message?: string;
  };
}

/** 接口错误：携带后端错误码与 HTTP 状态码。 */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.code = code;
    this.status = status;
  }

  /** 是否是「未登录 / 会话失效」。 */
  get isUnauthorized(): boolean {
    return this.status === 401;
  }

  /** 是否是「必须先修改初始密码」。 */
  get isPasswordChangeRequired(): boolean {
    return this.code === "password_change_required";
  }
}

/** 请求选项。 */
export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  /** 请求体，序列化为 JSON。 */
  body?: unknown;
  /** 查询参数，值为 undefined 的键会被忽略。 */
  query?: Record<string, string | number | boolean | undefined>;
  /** 附加请求头。 */
  headers?: Record<string, string>;
}

/** 构造带查询参数的接口地址。 */
export function buildUrl(path: string, query?: ApiRequestOptions["query"]): string {
  const url = `${API_PREFIX}${path}`;
  if (!query) return url;

  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined) continue;
    params.set(key, String(value));
  }
  const qs = params.toString();
  return qs ? `${url}?${qs}` : url;
}

/**
 * 发起一次 REST 请求并返回解析后的 JSON。
 *
 * 失败时抛出 ApiError，携带后端的错误码与文案；
 * 网络异常与非 JSON 响应也会被转换成 ApiError，方便界面统一提示。
 */
export async function apiRequest<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json" };

  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (WRITE_METHODS.has(method)) {
    headers[CSRF_HEADER] = "1";
  }
  Object.assign(headers, options.headers ?? {});

  let response: Response;
  try {
    response = await fetch(buildUrl(path, options.query), {
      method,
      headers,
      // 同源部署，携带会话 Cookie。
      credentials: "include",
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
  } catch {
    throw new ApiError("network_error", "无法连接服务端，请检查网络或后端服务状态", 0);
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text.length > 0) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = null;
    }
  }

  if (!response.ok) {
    const body = (payload ?? {}) as ApiErrorBody;
    const code = body.error?.code ?? `http_${response.status}`;
    const message = body.error?.message ?? response.statusText ?? "请求失败";
    throw new ApiError(code, message, response.status);
  }

  return payload as T;
}

/** GET 请求。 */
export function apiGet<T>(path: string, query?: ApiRequestOptions["query"]): Promise<T> {
  return apiRequest<T>(path, { method: "GET", query });
}

/** POST 请求。 */
export function apiPost<T>(path: string, body?: unknown): Promise<T> {
  return apiRequest<T>(path, { method: "POST", body });
}

/** PATCH 请求。 */
export function apiPatch<T>(path: string, body?: unknown): Promise<T> {
  return apiRequest<T>(path, { method: "PATCH", body });
}

/** DELETE 请求。 */
export function apiDelete<T>(path: string, body?: unknown): Promise<T> {
  return apiRequest<T>(path, { method: "DELETE", body });
}

/** 上传进度回调：已上传字节数与总字节数。 */
export type UploadProgressHandler = (loaded: number, total: number) => void;

/**
 * 上传文件（multipart/form-data）。
 *
 * 用 XMLHttpRequest 而不是 fetch：只有它能给出上传进度。
 * 官方漏洞包动辄几百 MB，没有进度条，管理员会以为页面卡死。
 */
export function apiUpload<T>(
  path: string,
  formData: FormData,
  onProgress?: UploadProgressHandler,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", buildUrl(path));
    // 同源部署，携带会话 Cookie。
    xhr.withCredentials = true;
    xhr.setRequestHeader("Accept", "application/json");
    // 写操作要带 CSRF 头；Content-Type 不能设，
    // 浏览器要自己补 multipart 的 boundary。
    xhr.setRequestHeader(CSRF_HEADER, "1");

    xhr.upload.onprogress = (event) => {
      if (onProgress && event.lengthComputable) {
        onProgress(event.loaded, event.total);
      }
    };
    xhr.onload = () => {
      let payload: unknown = null;
      const text = xhr.responseText;
      if (text) {
        try {
          payload = JSON.parse(text);
        } catch {
          payload = null;
        }
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(payload as T);
        return;
      }
      const body = (payload ?? {}) as ApiErrorBody;
      const code = body.error?.code ?? `http_${xhr.status}`;
      const message = body.error?.message ?? xhr.statusText ?? "上传失败";
      reject(new ApiError(code, message, xhr.status));
    };
    xhr.onerror = () => {
      reject(new ApiError("network_error", "上传失败，请检查网络或后端服务状态", 0));
    };
    xhr.onabort = () => {
      reject(new ApiError("network_error", "上传已取消", 0));
    };
    xhr.send(formData);
  });
}

/** 把异常转换成可直接展示给用户的文案。 */
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "发生未知错误";
}
