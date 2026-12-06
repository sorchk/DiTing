"use client";

// 个人中心：账号信息、修改密码、OTP / 恢复码管理。
//
// 单用户模式：系统只有一个身份（默认 DiTing），没有角色与邮箱；
// 账号信息只展示这一份身份，OTP / 恢复码状态直接落在 system_settings 的 auth.* 键。
//
// 后端契约：
//   GET  /profile/factors               → 二次因子状态
//   POST /profile/otp/setup              → {secret, provisioning_uri}（需当前密码）
//   POST /profile/otp/confirm            → {recovery_codes[]}（同一事务内置启用并生成恢复码）
//   POST /profile/otp/disable            → 停用（需当前密码 + 动态口令）
//   POST /profile/recovery/regenerate    → {recovery_codes[]}（需当前密码，已启用 OTP 时还需口令）
//   PATCH /profile                       → 修改显示名称（需当前密码）
//   POST /profile/password               → 改密码（已启用 OTP 时还需口令）
//   GET  /profile/passkeys                → 已注册的 Passkey 列表
//   POST /profile/passkeys/options        → 注册挑战
//   POST /profile/passkeys/verify         → 校验注册响应并保存
//   POST /profile/passkeys/reauth         → 删除前的再认证挑战
//   DELETE /profile/passkeys/:id          → 删除（需当前密码 + 该 Passkey 断言）

import { useCallback, useEffect, useState } from "react";
import { Fingerprint, KeyRound, Loader2, ShieldAlert, ShieldCheck } from "lucide-react";
import QRCode from "qrcode";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Protected } from "@/components/protected";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiDelete, apiGet, apiPatch, apiPost, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import { createPasskey, getPasskeyAssertion, isPasskeySupported } from "@/lib/passkey";
import type {
  OTPSetupResponse,
  PasskeyAssertionOptions,
  PasskeyCreationOptions,
  PasskeyCredentialView,
  PasskeyListResponse,
  PasskeyOptionsResponse,
  PasskeyStatus,
  ProfileFactors,
  ProfileUpdateResponse,
  RecoveryCodesResponse,
} from "@/lib/types";

/** 个人中心主体。 */
function ProfileContent() {
  const { user, refresh } = useAuth();

  const [factors, setFactors] = useState<ProfileFactors | null>(null);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const [displayName, setDisplayName] = useState("");
  const [profilePassword, setProfilePassword] = useState("");
  const [profileSubmitting, setProfileSubmitting] = useState(false);

  const [setup, setSetup] = useState<OTPSetupResponse | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState("");
  const [setupPassword, setSetupPassword] = useState("");
  const [confirmCode, setConfirmCode] = useState("");
  const [otpBusy, setOtpBusy] = useState(false);

  const [disablePassword, setDisablePassword] = useState("");
  const [disableCode, setDisableCode] = useState("");

  const [recoveryPassword, setRecoveryPassword] = useState("");
  const [recoveryCodeInput, setRecoveryCodeInput] = useState("");
  const [recoveryBusy, setRecoveryBusy] = useState(false);

  const [newCodes, setNewCodes] = useState<string[]>([]);

  const [passkeys, setPasskeys] = useState<PasskeyCredentialView[]>([]);
  const [passkeyStatus, setPasskeyStatus] = useState<PasskeyStatus | null>(null);
  const [passkeyName, setPasskeyName] = useState("");
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  // 待删除的 Passkey：删除需要「当前密码 + 该 Passkey 的一次断言」。
  const [deleteTarget, setDeleteTarget] = useState<PasskeyCredentialView | null>(null);
  const [deletePassword, setDeletePassword] = useState("");

  // 拉取二次因子状态。取数与写状态分开，避免在 effect 里直接同步 setState。
  const fetchFactors = useCallback(async () => {
    return apiGet<ProfileFactors>("/profile/factors");
  }, []);

  // 拉取 Passkey 列表。
  const fetchPasskeys = useCallback(async () => {
    const data = await apiGet<PasskeyListResponse>("/profile/passkeys");
    return data.passkeys ?? [];
  }, []);

  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const data = await fetchFactors();
        if (!active) return;
        setFactors(data);
        setDisplayName(user?.display_name ?? "");
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      }
    })();
    return () => {
      active = false;
    };
  }, [fetchFactors, user?.display_name]);

  // Passkey 可用性与列表：页面进来就拉一次。
  useEffect(() => {
    let active = true;
    void (async () => {
      try {
        const [status, items] = await Promise.all([
          apiGet<PasskeyStatus>("/auth/passkey/status"),
          fetchPasskeys(),
        ]);
        if (!active) return;
        setPasskeyStatus(status);
        setPasskeys(items);
      } catch {
        // Passkey 不可用时只隐藏入口，不影响其它设置。
      }
    })();
    return () => {
      active = false;
    };
  }, [fetchPasskeys]);

  /** 注册一个新的 Passkey。 */
  async function handlePasskeyRegister() {
    if (passkeyBusy) return;
    setPasskeyBusy(true);
    try {
      const options = await apiPost<PasskeyOptionsResponse>("/profile/passkeys/options", {
        name: passkeyName.trim(),
      });
      const credential = await createPasskey(options.public_key as PasskeyCreationOptions);
      await apiPost("/profile/passkeys/verify", {
        challenge_id: options.challenge_id,
        credential,
      });
      setPasskeyName("");
      setPasskeys(await fetchPasskeys());
      setFactors(await fetchFactors());
      await refresh();
      toast.success("Passkey 已注册");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setPasskeyBusy(false);
    }
  }

  /** 删除一个 Passkey：当前密码 + 该 Passkey 的一次断言，缺一不可。 */
  async function handlePasskeyDelete() {
    if (passkeyBusy || !deleteTarget) return;
    if (!deletePassword) {
      toast.error("请输入当前密码");
      return;
    }

    setPasskeyBusy(true);
    try {
      const options = await apiPost<PasskeyOptionsResponse>("/profile/passkeys/reauth", {
        passkey_id: deleteTarget.id,
      });
      const credential = await getPasskeyAssertion(options.public_key as PasskeyAssertionOptions);
      await apiDelete(`/profile/passkeys/${deleteTarget.id}`, {
        password: deletePassword,
        challenge_id: options.challenge_id,
        credential,
      });
      setDeleteTarget(null);
      setDeletePassword("");
      setPasskeys(await fetchPasskeys());
      setFactors(await fetchFactors());
      await refresh();
      toast.success("Passkey 已删除");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handleChangePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    if (!currentPassword) {
      toast.error("请输入当前密码");
      return;
    }
    if (newPassword.length < 8) {
      toast.error("新密码至少 8 位");
      return;
    }
    if (newPassword !== confirmPassword) {
      toast.error("两次输入的新密码不一致");
      return;
    }

    setSubmitting(true);
    try {
      const body: Record<string, string> = {
        current_password: currentPassword,
        new_password: newPassword,
      };
      // 账号已启用 OTP 时，改密码必须再过一次第二因子。
      if (factors?.otp_enabled) {
        if (confirmCode.length !== 6) {
          toast.error("请输入 6 位动态口令");
          return;
        }
        body.code = confirmCode;
      }
      await apiPost("/profile/password", body);
      toast.success("密码已更新");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setConfirmCode("");
      await refresh();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleProfileUpdate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (profileSubmitting) return;
    if (!profilePassword) {
      toast.error("请输入当前密码");
      return;
    }

    setProfileSubmitting(true);
    try {
      const resp = await apiPatch<ProfileUpdateResponse>("/profile", {
        display_name: displayName.trim(),
        current_password: profilePassword,
      });
      toast.success("资料已更新");
      setProfilePassword("");
      await refresh();
      if (resp.username) setDisplayName(resp.username);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setProfileSubmitting(false);
    }
  }

  async function handleOTPSetup(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (otpBusy) return;
    if (!setupPassword) {
      toast.error("请输入当前密码");
      return;
    }

    setOtpBusy(true);
    try {
      const resp = await apiPost<OTPSetupResponse>("/profile/otp/setup", {
        current_password: setupPassword,
      });
      setSetup(resp);
      setSetupPassword("");
      const url = await QRCode.toDataURL(resp.provisioning_uri, { width: 220, margin: 1 });
      setQrDataUrl(url);
      toast.success("密钥已生成，请用验证器扫码并输入一次动态口令");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setOtpBusy(false);
    }
  }

  async function handleOTPConfirm() {
    if (otpBusy) return;
    if (confirmCode.length !== 6) {
      toast.error("请输入 6 位动态口令");
      return;
    }

    setOtpBusy(true);
    try {
      const resp = await apiPost<RecoveryCodesResponse>("/profile/otp/confirm", {
        code: confirmCode,
      });
      setNewCodes(resp.recovery_codes);
      setSetup(null);
      setQrDataUrl("");
      setConfirmCode("");
      setFactors(await fetchFactors());
      toast.success("二次验证已启用");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setOtpBusy(false);
    }
  }

  async function handleOTPDisable() {
    if (otpBusy) return;
    if (!disablePassword) {
      toast.error("请输入当前密码");
      return;
    }
    if (disableCode.length !== 6) {
      toast.error("请输入 6 位动态口令");
      return;
    }

    setOtpBusy(true);
    try {
      await apiPost("/profile/otp/disable", {
        current_password: disablePassword,
        code: disableCode,
      });
      setDisablePassword("");
      setDisableCode("");
      setFactors(await fetchFactors());
      toast.success("二次验证已停用");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setOtpBusy(false);
    }
  }

  async function handleRecoveryRegenerate() {
    if (recoveryBusy) return;
    if (!recoveryPassword) {
      toast.error("请输入当前密码");
      return;
    }
    if (factors?.otp_enabled && recoveryCodeInput.length !== 6) {
      toast.error("请输入 6 位动态口令");
      return;
    }

    setRecoveryBusy(true);
    try {
      const body: Record<string, string> = { current_password: recoveryPassword };
      if (factors?.otp_enabled) body.code = recoveryCodeInput;
      const resp = await apiPost<RecoveryCodesResponse>("/profile/recovery/regenerate", body);
      setNewCodes(resp.recovery_codes);
      setRecoveryPassword("");
      setRecoveryCodeInput("");
      setFactors(await fetchFactors());
      toast.success("恢复码已重新生成，旧恢复码全部作废");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setRecoveryBusy(false);
    }
  }

  if (!user) return null;

  const otpEnabled = factors?.otp_enabled ?? user.otp_enabled;

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">个人中心</h1>
        <p className="text-sm text-muted-foreground">管理账号信息与登录凭据。</p>
      </div>

      {user.must_change_password ? (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
          <ShieldAlert className="mt-0.5 size-4 shrink-0 text-amber-600" aria-hidden />
          <div>
            <p className="font-medium">需要修改初始密码</p>
            <p className="text-xs text-muted-foreground">
              当前使用的是一次性临时密码，请先在「修改密码」页签设置新密码。
            </p>
          </div>
        </div>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">账号信息</CardTitle>
          <CardDescription>
            谛听是单用户系统，只有下面这一个身份；显示名称可在初始化时指定，也可在此修改。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <dt className="text-xs text-muted-foreground">显示名称</dt>
              <dd className="mt-1 font-mono text-sm">{user.display_name || user.username || "DiTing"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">OTP 已启用</dt>
              <dd className="mt-1 text-sm">{otpEnabled ? "是" : "否"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">剩余恢复码</dt>
              <dd className="mt-1 text-sm">{factors?.recovery_codes_remaining ?? "-"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">最近登录</dt>
              <dd className="mt-1 text-sm">{formatDateTime(user.last_login_at)}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">密码更新于</dt>
              <dd className="mt-1 text-sm">{formatDateTime(user.created_at)}</dd>
            </div>
          </dl>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">个人资料</CardTitle>
          <CardDescription>修改显示名称，需要当前密码确认。</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="max-w-md space-y-4" onSubmit={handleProfileUpdate}>
            <div className="space-y-2">
              <Label htmlFor="display-name">显示名称</Label>
              <Input
                id="display-name"
                value={displayName}
                onChange={(event) => setDisplayName(event.target.value)}
                placeholder="例如：DiTing"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="profile-password">当前密码</Label>
              <Input
                id="profile-password"
                type="password"
                autoComplete="current-password"
                value={profilePassword}
                onChange={(event) => setProfilePassword(event.target.value)}
                placeholder="请输入当前密码"
              />
            </div>
            <Button type="submit" disabled={profileSubmitting}>
              {profileSubmitting ? (
                <Loader2 className="size-4 animate-spin" aria-hidden />
              ) : (
                <ShieldCheck className="size-4" aria-hidden />
              )}
              保存资料
            </Button>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">安全设置</CardTitle>
          <CardDescription>修改密码与配置二次验证凭据。</CardDescription>
        </CardHeader>
        <CardContent>
          <Tabs defaultValue="password" className="gap-4">
            <TabsList>
              <TabsTrigger value="password">修改密码</TabsTrigger>
              <TabsTrigger value="otp">OTP</TabsTrigger>
              <TabsTrigger value="recovery">恢复码</TabsTrigger>
              <TabsTrigger value="passkey">Passkey</TabsTrigger>
            </TabsList>

            <TabsContent value="password">
              <form className="max-w-md space-y-4" onSubmit={handleChangePassword}>
                <div className="space-y-2">
                  <Label htmlFor="current-password">当前密码</Label>
                  <Input
                    id="current-password"
                    type="password"
                    autoComplete="current-password"
                    value={currentPassword}
                    onChange={(event) => setCurrentPassword(event.target.value)}
                    placeholder="请输入当前密码"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="new-password">新密码</Label>
                  <Input
                    id="new-password"
                    type="password"
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(event) => setNewPassword(event.target.value)}
                    placeholder="至少 8 位"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="confirm-password">确认新密码</Label>
                  <Input
                    id="confirm-password"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(event) => setConfirmPassword(event.target.value)}
                    placeholder="再次输入新密码"
                  />
                </div>
                {otpEnabled ? (
                  <div className="space-y-2">
                    <Label htmlFor="password-otp-code">动态口令</Label>
                    <InputOTP
                      id="password-otp-code"
                      maxLength={6}
                      value={confirmCode}
                      onChange={setConfirmCode}
                      containerClassName="justify-start"
                    >
                      <InputOTPGroup>
                        <InputOTPSlot index={0} />
                        <InputOTPSlot index={1} />
                        <InputOTPSlot index={2} />
                        <InputOTPSlot index={3} />
                        <InputOTPSlot index={4} />
                        <InputOTPSlot index={5} />
                      </InputOTPGroup>
                    </InputOTP>
                    <p className="text-xs text-muted-foreground">
                      账号已启用二次验证，改密码需要再输入一次动态口令。
                    </p>
                  </div>
                ) : null}
                <Separator />
                <Button type="submit" disabled={submitting}>
                  {submitting ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden />
                  ) : (
                    <KeyRound className="size-4" aria-hidden />
                  )}
                  更新密码
                </Button>
              </form>
            </TabsContent>

            <TabsContent value="otp" className="space-y-6">
              {otpEnabled ? (
                <div className="space-y-4">
                  <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm">
                    <div className="flex items-center gap-2 font-medium">
                      <ShieldCheck className="size-4 text-emerald-600" aria-hidden />
                      二次验证已启用
                    </div>
                    <p className="mt-1 text-xs text-muted-foreground">
                      登录时除密码外还需要动态口令或恢复码。
                    </p>
                  </div>
                  <form
                    className="max-w-md space-y-4"
                    onSubmit={(event) => {
                      event.preventDefault();
                      void handleOTPDisable();
                    }}
                  >
                    <div className="space-y-2">
                      <Label htmlFor="disable-password">当前密码</Label>
                      <Input
                        id="disable-password"
                        type="password"
                        autoComplete="current-password"
                        value={disablePassword}
                        onChange={(event) => setDisablePassword(event.target.value)}
                        placeholder="请输入当前密码"
                      />
                    </div>
                    <div className="space-y-2">
                      <Label htmlFor="disable-code">动态口令</Label>
                      <InputOTP
                        id="disable-code"
                        maxLength={6}
                        value={disableCode}
                        onChange={setDisableCode}
                        containerClassName="justify-start"
                      >
                        <InputOTPGroup>
                          <InputOTPSlot index={0} />
                          <InputOTPSlot index={1} />
                          <InputOTPSlot index={2} />
                          <InputOTPSlot index={3} />
                          <InputOTPSlot index={4} />
                          <InputOTPSlot index={5} />
                        </InputOTPGroup>
                      </InputOTP>
                    </div>
                    <Button type="submit" variant="outline" disabled={otpBusy}>
                      {otpBusy ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <KeyRound className="size-4" aria-hidden />
                      )}
                      停用二次验证
                    </Button>
                  </form>
                </div>
              ) : setup ? (
                <div className="space-y-4">
                  <div className="space-y-2">
                    <p className="text-sm">
                      用验证器 App 扫描二维码，或手动输入密钥，然后输入一次动态口令完成绑定。
                    </p>
                  </div>
                  {qrDataUrl ? (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img
                      src={qrDataUrl}
                      alt="OTP 二维码"
                      width={220}
                      height={220}
                      className="rounded-lg border bg-white p-2"
                    />
                  ) : null}
                  <div className="space-y-2">
                    <Label>密钥</Label>
                    <code className="block rounded-md border bg-muted px-3 py-2 font-mono text-xs break-all">
                      {setup.secret}
                    </code>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="confirm-otp-code">动态口令</Label>
                    <InputOTP
                      id="confirm-otp-code"
                      maxLength={6}
                      value={confirmCode}
                      onChange={setConfirmCode}
                      containerClassName="justify-start"
                    >
                      <InputOTPGroup>
                        <InputOTPSlot index={0} />
                        <InputOTPSlot index={1} />
                        <InputOTPSlot index={2} />
                        <InputOTPSlot index={3} />
                        <InputOTPSlot index={4} />
                        <InputOTPSlot index={5} />
                      </InputOTPGroup>
                    </InputOTP>
                  </div>
                  <Button type="button" onClick={() => void handleOTPConfirm()} disabled={otpBusy}>
                    {otpBusy ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden />
                    ) : (
                      <ShieldCheck className="size-4" aria-hidden />
                    )}
                    确认启用
                  </Button>
                </div>
              ) : (
                <form className="max-w-md space-y-4" onSubmit={handleOTPSetup}>
                  <p className="text-sm text-muted-foreground">
                    绑定 TOTP 验证器后，登录除密码外还需要动态口令；一旦启用，修改密码也需要动态口令。
                  </p>
                  <div className="space-y-2">
                    <Label htmlFor="setup-password">当前密码</Label>
                    <Input
                      id="setup-password"
                      type="password"
                      autoComplete="current-password"
                      value={setupPassword}
                      onChange={(event) => setSetupPassword(event.target.value)}
                      placeholder="请输入当前密码"
                    />
                  </div>
                  <Button type="submit" disabled={otpBusy}>
                    {otpBusy ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden />
                    ) : (
                      <KeyRound className="size-4" aria-hidden />
                    )}
                    生成绑定密钥
                  </Button>
                </form>
              )}
            </TabsContent>

            <TabsContent value="recovery" className="space-y-4">
              <div className="rounded-lg border border-dashed p-4 text-sm">
                <p className="font-medium">恢复码</p>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                  恢复码是二次验证的兜底手段，无法使用验证器时可用它登录。
                  每次重新生成都会作废旧的全部恢复码，剩余{" "}
                  {factors?.recovery_codes_remaining ?? 0} 组。
                </p>
              </div>
              <form
                className="max-w-md space-y-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  void handleRecoveryRegenerate();
                }}
              >
                <div className="space-y-2">
                  <Label htmlFor="recovery-password">当前密码</Label>
                  <Input
                    id="recovery-password"
                    type="password"
                    autoComplete="current-password"
                    value={recoveryPassword}
                    onChange={(event) => setRecoveryPassword(event.target.value)}
                    placeholder="请输入当前密码"
                  />
                </div>
                {otpEnabled ? (
                  <div className="space-y-2">
                    <Label htmlFor="recovery-otp-code">动态口令</Label>
                    <InputOTP
                      id="recovery-otp-code"
                      maxLength={6}
                      value={recoveryCodeInput}
                      onChange={setRecoveryCodeInput}
                      containerClassName="justify-start"
                    >
                      <InputOTPGroup>
                        <InputOTPSlot index={0} />
                        <InputOTPSlot index={1} />
                        <InputOTPSlot index={2} />
                        <InputOTPSlot index={3} />
                        <InputOTPSlot index={4} />
                        <InputOTPSlot index={5} />
                      </InputOTPGroup>
                    </InputOTP>
                  </div>
                ) : null}
                <Button type="submit" variant="outline" disabled={recoveryBusy}>
                  {recoveryBusy ? (
                    <Loader2 className="size-4 animate-spin" aria-hidden />
                  ) : (
                    <KeyRound className="size-4" aria-hidden />
                  )}
                  重新生成恢复码
                </Button>
              </form>
            </TabsContent>

            <TabsContent value="passkey" className="space-y-6">
              {passkeyStatus?.available === false ? (
                <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
                  <div className="flex items-center gap-2 font-medium">
                    <ShieldAlert className="size-4 text-amber-600" aria-hidden />
                    Passkey 当前不可用
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    {passkeyStatus.reason ?? "服务端未启用 Passkey。"}
                  </p>
                </div>
              ) : null}

              <div className="rounded-lg border border-dashed p-4 text-sm">
                <p className="font-medium">Passkey</p>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                  Passkey 是绑定在设备上的生物识别或 PIN 凭据：注册后可以用它免密登录，
                  也可以作为密码之后的第二因子。删除需要当前密码加上该 Passkey 的一次验证。
                </p>
              </div>

              {passkeys.length > 0 ? (
                <ul className="space-y-3">
                  {passkeys.map((item) => (
                    <li key={item.id} className="rounded-lg border p-4 text-sm">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Fingerprint className="size-4" aria-hidden />
                          <span className="font-medium">{item.name}</span>
                          {item.backup_state ? (
                            <span className="rounded border px-1.5 py-0.5 text-xs text-muted-foreground">
                              已同步
                            </span>
                          ) : null}
                        </div>
                        {deleteTarget?.id === item.id ? null : (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            onClick={() => {
                              setDeleteTarget(item);
                              setDeletePassword("");
                            }}
                          >
                            删除
                          </Button>
                        )}
                      </div>
                      <p className="mt-2 text-xs text-muted-foreground">
                        注册于 {formatDateTime(item.created_at)} · 最近使用{" "}
                        {item.last_used_at ? formatDateTime(item.last_used_at) : "从未"}
                      </p>
                      {deleteTarget?.id === item.id ? (
                        <div className="mt-3 space-y-3 border-t pt-3">
                          <div className="space-y-2">
                            <Label htmlFor={`delete-password-${item.id}`}>当前密码</Label>
                            <Input
                              id={`delete-password-${item.id}`}
                              type="password"
                              autoComplete="current-password"
                              value={deletePassword}
                              onChange={(event) => setDeletePassword(event.target.value)}
                              placeholder="请输入当前密码"
                            />
                          </div>
                          <p className="text-xs text-muted-foreground">
                            提交后会弹出系统验证窗口，请用该 Passkey 完成一次验证。
                          </p>
                          <div className="flex gap-2">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              disabled={passkeyBusy}
                              onClick={() => {
                                setDeleteTarget(null);
                                setDeletePassword("");
                              }}
                            >
                              取消
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="destructive"
                              disabled={passkeyBusy}
                              onClick={() => void handlePasskeyDelete()}
                            >
                              {passkeyBusy ? (
                                <Loader2 className="size-4 animate-spin" aria-hidden />
                              ) : (
                                <Fingerprint className="size-4" aria-hidden />
                              )}
                              验证并删除
                            </Button>
                          </div>
                        </div>
                      ) : null}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-sm text-muted-foreground">还没有注册任何 Passkey。</p>
              )}

              {passkeyStatus?.available !== false ? (
                <form
                  className="max-w-md space-y-4"
                  onSubmit={(event) => {
                    event.preventDefault();
                    void handlePasskeyRegister();
                  }}
                >
                  <div className="space-y-2">
                    <Label htmlFor="passkey-name">设备名称</Label>
                    <Input
                      id="passkey-name"
                      value={passkeyName}
                      onChange={(event) => setPasskeyName(event.target.value)}
                      placeholder="例如：MacBook Pro"
                    />
                    <p className="text-xs text-muted-foreground">
                      留空则自动命名为「Passkey N」。多个设备请分别注册，便于识别与删除。
                    </p>
                  </div>
                  <Button type="submit" disabled={passkeyBusy || !isPasskeySupported()}>
                    {passkeyBusy ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden />
                    ) : (
                      <Fingerprint className="size-4" aria-hidden />
                    )}
                    注册新 Passkey
                  </Button>
                  {!isPasskeySupported() ? (
                    <p className="text-xs text-muted-foreground">
                      当前浏览器不支持 Passkey，请换用支持 WebAuthn 的浏览器。
                    </p>
                  ) : null}
                </form>
              ) : null}
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>

      {newCodes.length > 0 ? (
        <Card className="border-amber-500/50">
          <CardHeader>
            <CardTitle className="text-base">请立即保存恢复码</CardTitle>
            <CardDescription>
              恢复码只展示这一次，关闭后无法再次查看。请离线保存，必要时可用于登录。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
              {newCodes.map((code) => (
                <li
                  key={code}
                  className="rounded-md border bg-muted px-3 py-2 text-center font-mono text-sm"
                >
                  {code}
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}

/** 个人中心页。 */
export default function ProfilePage() {
  return (
    <Protected>
      <ProfileContent />
    </Protected>
  );
}
