"use client";

// 登录页：密码登录 + 可选的二次因子（动态口令 / 恢复码）登录。
//
// 后端契约：
//   POST /auth/login          → {user, requires_second_factor, challenge_id?, available_factors?}
//   POST /auth/login/otp      → {user, auth_level}
//   POST /auth/login/recovery → {user, auth_level}
//
// requires_second_factor 为 true 时还没有建立会话，必须再走一步验证。

import { useState } from "react";
import { useRouter } from "next/navigation";
import { KeyRound, Loader2, LogIn, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import { errorMessage, apiPost } from "@/lib/api";
import type { LoginResponse, SecondFactorLoginResponse } from "@/lib/types";

/** 二次因子方式。 */
type Factor = "otp" | "recovery";

/** 待完成的二次因子登录。 */
interface PendingSecondFactor {
  challengeId: string;
  factors: Factor[];
}

/** 登录页。 */
function LoginPage() {
  const router = useRouter();
  const { setUser } = useAuth();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [pending, setPending] = useState<PendingSecondFactor | null>(null);
  const [otpCode, setOtpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function handlePasswordLogin(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;
    if (!username.trim() || !password) {
      toast.error("请输入用户名和密码");
      return;
    }

    setSubmitting(true);
    try {
      const resp = await apiPost<LoginResponse>("/auth/login", {
        username: username.trim(),
        password,
      });
      if (resp.requires_second_factor) {
        const factors = (resp.available_factors ?? []) as Factor[];
        setPending({
          challengeId: resp.challenge_id ?? "",
          factors: factors.length > 0 ? factors : ["otp"],
        });
        toast.info("该账号已开启二次验证，请完成验证");
        return;
      }
      setUser(resp.user);
      toast.success("登录成功");
      router.replace(resp.user.must_change_password ? "/profile" : "/search");
    } catch (error) {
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
      const resp = await apiPost<SecondFactorLoginResponse>("/auth/login/otp", {
        challenge_id: pending.challengeId,
        code: otpCode,
      });
      setUser(resp.user);
      toast.success("登录成功");
      router.replace(resp.user.must_change_password ? "/profile" : "/search");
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
      const resp = await apiPost<SecondFactorLoginResponse>("/auth/login/recovery", {
        challenge_id: pending.challengeId,
        code: recoveryCode.trim(),
      });
      setUser(resp.user);
      toast.success("登录成功");
      router.replace(resp.user.must_change_password ? "/profile" : "/search");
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
                  账号 {username} 已开启二次验证，请完成以下任一验证方式。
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

                <Button type="button" variant="ghost" className="w-full" onClick={backToPassword}>
                  返回重新输入密码
                </Button>
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardHeader>
                <CardTitle className="text-xl">登录</CardTitle>
                <CardDescription>使用系统账号登录谛听。</CardDescription>
              </CardHeader>
              <CardContent>
                <form className="space-y-4" onSubmit={handlePasswordLogin}>
                  <div className="space-y-2">
                    <Label htmlFor="username">用户名</Label>
                    <Input
                      id="username"
                      name="username"
                      autoComplete="username"
                      autoFocus
                      value={username}
                      onChange={(event) => setUsername(event.target.value)}
                      placeholder="请输入用户名"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="password">密码</Label>
                    <Input
                      id="password"
                      name="password"
                      type="password"
                      autoComplete="current-password"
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
