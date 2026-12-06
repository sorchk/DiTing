"use client";

// 登录页：单用户模式，登录只需要密码；启用了二次因子时再走一步验证。
//
// 系统只有一个身份（默认 DiTing），因此没有用户名输入框。
//
// 后端契约：
//   POST /auth/login          → {ok, username} 或 {need_second_factor, challenge_id, available_factors}
//   POST /auth/login/otp      → {ok, username, auth_level}
//   POST /auth/login/recovery → {ok, username, auth_level}
//   POST /auth/login/passkey/options → {challenge_id, public_key}
//   POST /auth/login/passkey/verify  → {ok, username, auth_level}
//
// need_second_factor 为 true 时还没有建立会话，必须再走一步验证。

import { useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Fingerprint, KeyRound, Loader2, LogIn, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import { ApiError, apiGet, apiPost, errorMessage } from "@/lib/api";
import { getPasskeyAssertion, isPasskeySupported } from "@/lib/passkey";
import type {
  LoginResponse,
  PasskeyAssertionOptions,
  PasskeyOptionsResponse,
  PasskeyStatus,
  SecondFactorLoginResponse,
  SessionUser,
} from "@/lib/types";

/** 二次因子方式。 */
type Factor = "otp" | "recovery" | "passkey";

/** 待完成的二次因子登录。 */
interface PendingSecondFactor {
  challengeId: string;
  factors: Factor[];
}

/** 登录页。 */
function LoginPage() {
  const router = useRouter();
  const { setUser } = useAuth();

  const [password, setPassword] = useState("");
  const [pending, setPending] = useState<PendingSecondFactor | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  // 系统尚未初始化时为真：展示「前往初始化」的提示条。
  const [notInitialized, setNotInitialized] = useState(false);
  // 服务端是否可用 Passkey（用 IP 访问时不可用）。
  const [passkeyAvailable, setPasskeyAvailable] = useState(false);
  // Passkey 仪式进行中：单独一个忙碌态，避免和密码登录互相干扰。
  const [passkeyBusy, setPasskeyBusy] = useState(false);

  // 登录页要决定是否展示「使用 Passkey 登录」按钮，需要先问服务端。
  useEffect(() => {
    if (!isPasskeySupported()) return;
    let cancelled = false;
    apiGet<PasskeyStatus>("/auth/passkey/status")
      .then((status) => {
        if (!cancelled) setPasskeyAvailable(status.available);
      })
      .catch(() => {
        // 拿不到状态就不显示 Passkey 入口，不影响密码登录。
      });
    return () => {
      cancelled = true;
    };
  }, []);

  /** 二次因子通过后统一取一次用户信息，决定跳转目标。 */
  async function finishLogin() {
    const me = await apiGet<SessionUser>("/auth/me");
    setUser(me);
    toast.success("登录成功");
    router.replace(me.must_change_password ? "/profile" : "/search");
  }

  /**
   * 走一遍 Passkey 断言并提交校验。
   *
   * challengeID 为空表示免密登录（可发现凭据）；
   * 非空表示「密码 + Passkey」的第二因子。
   */
  async function runPasskeyAssertion(challengeID: string) {
    const options = await apiPost<PasskeyOptionsResponse>("/auth/login/passkey/options", {
      challenge_id: challengeID,
    });
    const credential = await getPasskeyAssertion(options.public_key as PasskeyAssertionOptions);
    await apiPost<SecondFactorLoginResponse>("/auth/login/passkey/verify", {
      challenge_id: options.challenge_id,
      credential,
    });
  }

  /** 免密登录：用 Passkey 直接登录。 */
  async function handlePasskeyLogin() {
    if (passkeyBusy) return;
    setPasskeyBusy(true);
    try {
      await runPasskeyAssertion("");
      await finishLogin();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setPasskeyBusy(false);
    }
  }

  /** 第二因子：用 Passkey 完成「密码 + Passkey」登录。 */
  async function handlePasskeyFactor() {
    if (passkeyBusy || !pending) return;
    setPasskeyBusy(true);
    try {
      await runPasskeyAssertion(pending.challengeId);
      await finishLogin();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setPasskeyBusy(false);
    }
  }

  async function handlePasswordLogin(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    if (!password) {
      toast.error("请输入密码");
      return;
    }

    setSubmitting(true);
    setNotInitialized(false);
    try {
      const result = await apiPost<LoginResponse>("/auth/login", { password });

      // 需要二次因子：后端尚未建立会话，先停在第二步。
      if (result.need_second_factor) {
        const factors = (result.available_factors ?? []) as Factor[];
        setPending({
          challengeId: result.challenge_id ?? "",
          factors: factors.length > 0 ? factors : ["otp"],
        });
        setPassword("");
        toast.info("系统已开启二次验证，请完成验证");
        return;
      }

      // 登录成功：再取一次资料（登录响应只带用户名），
      // 据此决定跳个人中心（强制改密）还是检索页。
      await finishLogin();
    } catch (error) {
      if (error instanceof ApiError && error.code === "setup_not_configured") {
        setNotInitialized(true);
      }
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleOTPVerify(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || !pending) return;
    if (otpCode.length !== 6) {
      toast.error("请输入 6 位动态口令");
      return;
    }

    setSubmitting(true);
    try {
      await apiPost<SecondFactorLoginResponse>("/auth/login/otp", {
        challenge_id: pending.challengeId,
        code: otpCode,
      });
      await finishLogin();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleRecoveryVerify(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || !pending) return;
    if (!recoveryCode.trim()) {
      toast.error("请输入恢复码");
      return;
    }

    setSubmitting(true);
    try {
      await apiPost<SecondFactorLoginResponse>("/auth/login/recovery", {
        challenge_id: pending.challengeId,
        code: recoveryCode.trim(),
      });
      await finishLogin();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  function backToPassword() {
    setPending(null);
    setOtpCode("");
    setRecoveryCode("");
    setPassword("");
  }

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      <section className="hidden flex-1 flex-col justify-between bg-secondary/40 p-10 lg:flex">
        <div className="flex items-center gap-2 text-lg font-semibold">
          <ShieldCheck className="size-5" aria-hidden />
          谛听 DiTing
        </div>
        <div className="space-y-3">
          <h1 className="text-3xl font-semibold tracking-tight">漏洞情报，尽在掌握</h1>
          <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
            谛听汇聚多源漏洞情报，提供语义检索、版本比对与增强分析能力，
            帮助安全团队更快定位与处置风险。
          </p>
        </div>
        <p className="text-xs text-muted-foreground">谛听 DiTing · 漏洞情报检索与管理系统</p>
      </section>

      <section className="flex flex-1 items-center justify-center p-6">
        <div className="w-full max-w-sm space-y-6">
          <div className="space-y-1 lg:hidden">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldCheck className="size-5" aria-hidden />
              谛听 DiTing
            </div>
          </div>

          {pending ? (
            <Card>
              <CardHeader>
                <CardTitle className="text-xl">二次验证</CardTitle>
                <CardDescription>
                  系统已开启二次验证，请完成以下任一验证方式。
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-6">
                {pending.factors.includes("otp") ? (
                  <form className="space-y-4" onSubmit={handleOTPVerify}>
                    <div className="space-y-2">
                      <Label htmlFor="otp-code">动态口令</Label>
                      <InputOTP
                        id="otp-code"
                        maxLength={6}
                        value={otpCode}
                        onChange={setOtpCode}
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
                    <Button type="submit" className="w-full" disabled={submitting}>
                      {submitting ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <KeyRound className="size-4" aria-hidden />
                      )}
                      验证并登录
                    </Button>
                  </form>
                ) : null}

                {pending.factors.includes("recovery") ? (
                  <form className="space-y-4" onSubmit={handleRecoveryVerify}>
                    <div className="space-y-2">
                      <Label htmlFor="recovery-code">恢复码</Label>
                      <Input
                        id="recovery-code"
                        value={recoveryCode}
                        onChange={(event) => setRecoveryCode(event.target.value)}
                        placeholder="XXXX-XXXX"
                        autoComplete="one-time-code"
                      />
                      <p className="text-xs text-muted-foreground">
                        恢复码只能在启用二次验证时获取，且每个恢复码只能使用一次。
                      </p>
                    </div>
                    <Button type="submit" className="w-full" variant="outline" disabled={submitting}>
                      {submitting ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <KeyRound className="size-4" aria-hidden />
                      )}
                      用恢复码登录
                    </Button>
                  </form>
                ) : null}

                {pending.factors.includes("passkey") ? (
                  <div className="space-y-2">
                    <Button
                      type="button"
                      className="w-full"
                      variant="outline"
                      disabled={passkeyBusy}
                      onClick={handlePasskeyFactor}
                    >
                      {passkeyBusy ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <Fingerprint className="size-4" aria-hidden />
                      )}
                      用 Passkey 验证
                    </Button>
                    <p className="text-xs text-muted-foreground">
                      使用已注册的 Passkey 完成第二步验证，密码仍然需要先输入。
                    </p>
                  </div>
                ) : null}

                <Button type="button" variant="ghost" className="w-full" onClick={backToPassword}>
                  返回重新输入密码
                </Button>
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardHeader>
                <CardTitle className="text-xl">登录</CardTitle>
                <CardDescription>谛听是单用户系统，使用密码即可登录。</CardDescription>
              </CardHeader>
              <CardContent>
                {notInitialized ? (
                  <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
                    <p className="font-medium">系统尚未初始化</p>
                    <p className="mt-1 text-xs text-muted-foreground">
                      需要先为系统设置密码并完成初始化。
                    </p>
                    <Button size="sm" className="mt-2" render={<Link href="/setup" />}>
                      前往初始化
                    </Button>
                  </div>
                ) : null}

                <form className="space-y-4" onSubmit={handlePasswordLogin}>
                  <div className="space-y-2">
                    <Label>系统用户</Label>
                    <div className="rounded-md border bg-muted/40 px-3 py-2 text-sm">
                      DiTing
                    </div>
                    <p className="text-xs text-muted-foreground">
                      单用户模式：系统只有一个身份，登录只需输入密码。
                    </p>
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="password">密码</Label>
                    <Input
                      id="password"
                      name="password"
                      type="password"
                      autoComplete="current-password"
                      autoFocus
                      value={password}
                      onChange={(event) => setPassword(event.target.value)}
                      placeholder="请输入密码"
                    />
                  </div>
                  <Button type="submit" className="w-full" disabled={submitting}>
                    {submitting ? (
                      <Loader2 className="size-4 animate-spin" aria-hidden />
                    ) : (
                      <LogIn className="size-4" aria-hidden />
                    )}
                    登录
                  </Button>
                </form>

                {passkeyAvailable ? (
                  <div className="mt-4 space-y-2">
                    <Button
                      type="button"
                      className="w-full"
                      variant="outline"
                      disabled={passkeyBusy}
                      onClick={handlePasskeyLogin}
                    >
                      {passkeyBusy ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <Fingerprint className="size-4" aria-hidden />
                      )}
                      使用 Passkey 登录
                    </Button>
                    <p className="text-xs text-muted-foreground">
                      已注册 Passkey 的设备可以直接用系统解锁验证登录，无需输入密码。
                    </p>
                  </div>
                ) : null}
              </CardContent>
            </Card>
          )}

          <p className="text-center text-xs text-muted-foreground">
            登录即表示同意遵守平台安全使用规范。
          </p>
        </div>
      </section>
    </div>
  );
}

/** 登录页路由。 */
export default LoginPage;
