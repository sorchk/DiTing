// Passkey（WebAuthn）前端辅助。
//
// 后端下发的 public_key 就是 WebAuthn 的 PublicKeyCredentialCreationOptions
// 或 PublicKeyCredentialRequestOptions（JSON 形状），但浏览器 API 要求
// challenge、user.id、凭据 ID 用 ArrayBuffer 表示，因此这里做一次转换。
//
// 后端契约：
//   POST /auth/login/passkey/options → {challenge_id, public_key}
//   POST /auth/login/passkey/verify  → {ok, username, auth_level}
//
// 设计口径见 docs/superpowers/specs/2026-12-06-diting-passkey-design.md。

/** 注册选项（后端 PublicKeyCredentialCreationOptions 的 JSON 形状）。 */
export interface PasskeyCreationOptions {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams?: { type: string; alg: number }[];
  timeout?: number;
  excludeCredentials?: { type: string; id: string }[];
  authenticatorSelection?: {
    residentKey?: string;
    requireResidentKey?: boolean;
    userVerification?: string;
  };
  attestation?: string;
}

/** 断言选项（后端 PublicKeyCredentialRequestOptions 的 JSON 形状）。 */
export interface PasskeyAssertionOptions {
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: { type: string; id: string }[];
  userVerification?: string;
}

/** 浏览器的凭据对象（只取本项目用到的字段）。 */
interface BrowserCredential {
  id: string;
  rawId: ArrayBuffer;
  type: string;
  response: {
    clientDataJSON: ArrayBuffer;
    attestationObject?: ArrayBuffer;
    authenticatorData?: ArrayBuffer;
    signature?: ArrayBuffer;
    userHandle?: ArrayBuffer | null;
    transports?: string[];
  };
  toJSON?: () => unknown;
}

/** 浏览器是否支持 Passkey。 */
export function isPasskeySupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof navigator !== "undefined" &&
    typeof navigator.credentials?.create === "function" &&
    typeof navigator.credentials?.get === "function"
  );
}

/**
 * base64url 字符串转 ArrayBuffer。
 *
 * 兼容普通 base64（服务端某些字段可能带填充或用了标准字母表）。
 */
function decodeBase64(value: string): ArrayBuffer {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

/** ArrayBuffer 转 base64url 字符串（无填充）。 */
export function encodeBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** 把后端下发的注册选项转成浏览器可用的形式。 */
function toCreationOptions(options: PasskeyCreationOptions): PublicKeyCredentialCreationOptions {
  const result: PublicKeyCredentialCreationOptions = {
    rp: options.rp,
    user: {
      id: decodeBase64(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    challenge: decodeBase64(options.challenge),
    // 浏览器要求 pubKeyCredParams 非空：ES256 与 RS256 是最常见的两种算法。
    pubKeyCredParams: options.pubKeyCredParams?.length
      ? (options.pubKeyCredParams as PublicKeyCredentialParameters[])
      : [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
  };
  if (options.timeout) {
    result.timeout = options.timeout;
  }
  if (options.excludeCredentials?.length) {
    result.excludeCredentials = options.excludeCredentials.map((item) => ({
      type: item.type as PublicKeyCredentialType,
      id: decodeBase64(item.id),
    }));
  }
  if (options.authenticatorSelection) {
    const selection = options.authenticatorSelection;
    const criteria: AuthenticatorSelectionCriteria = {};
    if (selection.residentKey) {
      criteria.residentKey = selection.residentKey as ResidentKeyRequirement;
    }
    if (selection.requireResidentKey !== undefined) {
      criteria.requireResidentKey = selection.requireResidentKey;
    }
    if (selection.userVerification) {
      criteria.userVerification = selection.userVerification as UserVerificationRequirement;
    }
    result.authenticatorSelection = criteria;
  }
  if (options.attestation) {
    result.attestation = options.attestation as AttestationConveyancePreference;
  }
  return result;
}

/** 把后端下发的断言选项转成浏览器可用的形式。 */
function toRequestOptions(options: PasskeyAssertionOptions): PublicKeyCredentialRequestOptions {
  const result: PublicKeyCredentialRequestOptions = {
    challenge: decodeBase64(options.challenge),
  };
  if (options.timeout) {
    result.timeout = options.timeout;
  }
  if (options.rpId) {
    result.rpId = options.rpId;
  }
  if (options.allowCredentials?.length) {
    result.allowCredentials = options.allowCredentials.map((item) => ({
      type: item.type as PublicKeyCredentialType,
      id: decodeBase64(item.id),
    }));
  }
  if (options.userVerification) {
    result.userVerification = options.userVerification as UserVerificationRequirement;
  }
  return result;
}

/**
 * 把浏览器凭据转成后端可解析的 JSON。
 *
 * 优先用浏览器自带的 toJSON()；老浏览器没有该方法时手工拼装，
 * 字段与 PublicKeyCredential.toJSON() 一致（全部 base64url）。
 */
function credentialToJSON(credential: BrowserCredential): Record<string, unknown> {
  if (typeof credential.toJSON === "function") {
    const value = credential.toJSON();
    if (value) {
      return value as Record<string, unknown>;
    }
  }

  const response = credential.response;
  const responsePayload: Record<string, unknown> = {
    clientDataJSON: encodeBase64(response.clientDataJSON),
  };
  if (response.attestationObject) {
    responsePayload.attestationObject = encodeBase64(response.attestationObject);
  }
  if (response.authenticatorData) {
    responsePayload.authenticatorData = encodeBase64(response.authenticatorData);
  }
  if (response.signature) {
    responsePayload.signature = encodeBase64(response.signature);
  }
  if (response.userHandle) {
    responsePayload.userHandle = encodeBase64(response.userHandle);
  }
  if (response.transports?.length) {
    responsePayload.transports = response.transports;
  }
  return {
    id: credential.id,
    rawId: encodeBase64(credential.rawId),
    type: credential.type,
    response: responsePayload,
  };
}

/**
 * 注册一个新的 Passkey。
 *
 * 返回浏览器给出的原始凭据 JSON，直接交给后端校验。
 */
export async function createPasskey(options: PasskeyCreationOptions): Promise<unknown> {
  if (!isPasskeySupported()) {
    throw new Error("当前浏览器不支持 Passkey");
  }
  const credential = (await navigator.credentials.create({
    publicKey: toCreationOptions(options),
  })) as BrowserCredential | null;
  if (!credential) {
    throw new Error("浏览器未返回凭据");
  }
  return credentialToJSON(credential);
}

/**
 * 用已有的 Passkey 做一次断言（登录或再认证）。
 *
 * 返回浏览器给出的原始断言 JSON，直接交给后端校验。
 */
export async function getPasskeyAssertion(options: PasskeyAssertionOptions): Promise<unknown> {
  if (!isPasskeySupported()) {
    throw new Error("当前浏览器不支持 Passkey");
  }
  const credential = (await navigator.credentials.get({
    publicKey: toRequestOptions(options),
  })) as BrowserCredential | null;
  if (!credential) {
    throw new Error("浏览器未返回断言");
  }
  return credentialToJSON(credential);
}
