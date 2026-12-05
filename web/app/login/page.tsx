"use client";

// 登录页：单用户模式，登录只需要密码。
//
// 系统只有一个身份（默认 DiTing），因此没有用户名输入框。
// 二次因子（OTP / Passkey / 恢复码）后端路由本轮返回 501，
// 这里保留界面结构并给出「尚未开放」提示。

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { KeyRound, Loader2, LogIn, ShieldCheck } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ApiError, apiGet, apiPost, errorMessage } from "@/lib/api";
import type { LoginResponse, SessionUser } from "@/lib/types";

/** 登录方式。 */
type LoginTab = "password" | "otp" | "passkey" | "recovery";

/** 登录页。 */
function LoginPage() {
  const router = useRouter();
  const { setUser } = useAuth();

  const [tab, setTab] = useState<LoginTab>("password");
  const [password, setPassword] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  // 系统尚未初始化时为真：展示「前往初始化」的提示条。
  const [notInitialized, setNotInitialized] = useState(false);
  // 密码已通过、需要二次因子：保存挑战 ID 与可用因子。
  const [challenge, setChallenge] = useState<{ id: string; factors: string[] } | null>(null);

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
        setChallenge({
          id: result.challenge_id ?? "",
          factors: result.available_factors ?? ["otp", "passkey", "recovery"],
        });
        setPassword("");
        return;
      }

      // 登录成功：再取一次资料（登录响应只带用户名），
      // 据此决定跳个人中心（强制改密）还是检索页。
      const me = await apiGet<SessionUser>("/auth/me");
      setUser(me);
      toast.success("登录成功");
      router.replace(me.must_change_password ? "/profile" : "/search");
    } catch (error) {
      if (error instanceof ApiError && error.code === "setup_not_configured") {
        setNotInitialized(true);
      }
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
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

              <Tabs
                value={tab}
                onValueChange={(value) => setTab(value as LoginTab)}
                className="gap-4"
              >
                <TabsList className="grid w-full grid-cols-4">
                  <TabsTrigger value="password">密码</TabsTrigger>
                  <TabsTrigger value="otp">OTP</TabsTrigger>
                  <TabsTrigger value="passkey">Passkey</TabsTrigger>
                  <TabsTrigger value="recovery">恢复码</TabsTrigger>
                </TabsList>

                <TabsContent value="password" className="space-y-4">
                  {challenge ? (
                    <SecondFactorNotice
                      factors={challenge.factors}
                      onBack={() => setChallenge(null)}
                    />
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
                </TabsContent>

                <TabsContent value="otp" className="space-y-4">
                  <PendingLogin
                    title="OTP 登录"
                    description="输入绑定设备上的动态口令完成二次校验。后端 /auth/login/otp 路由尚未开放。"
                  />
                </TabsContent>

                <TabsContent value="passkey" className="space-y-4">
                  <PendingLogin
                    title="Passkey 登录"
                    description="使用平台认证器（WebAuthn）免密登录。后端 /auth/login/passkey 路由尚未开放。"
                  />
                </TabsContent>

                <TabsContent value="recovery" className="space-y-4">
                  <PendingLogin
                    title="恢复码登录"
                    description="使用一次性恢复码登录。后端 /auth/login/recovery 路由尚未开放。"
                    extra={
                      <div className="space-y-2">
                        <Label htmlFor="recovery-code">恢复码</Label>
                        <Input
                          id="recovery-code"
                          value={recoveryCode}
                          onChange={(event) => setRecoveryCode(event.target.value)}
                          placeholder="xxxx-xxxx-xxxx"
                        />
                      </div>
                    }
                  />
                </TabsContent>
              </Tabs>
            </CardContent>
          </Card>

          <p className="text-center text-xs text-muted-foreground">
            登录即表示同意遵守平台安全使用规范。
          </p>
        </div>
      </section>
    </div>
  );
}

/** 二次因子提示块：密码已通过，等待二因子校验。 */
function SecondFactorNotice({
  factors,
  onBack,
}: {
  factors: string[];
  onBack: () => void;
}) {
  const labels: Record<string, string> = {
    otp: "动态口令",
    passkey: "Passkey",
    recovery: "恢复码",
  };
  const names = factors.map((factor) => labels[factor] ?? factor);

  return (
    <div className="rounded-lg border border-dashed p-4 text-sm">
      <div className="mb-1 flex items-center gap-2 font-medium">
        <KeyRound className="size-4 text-muted-foreground" aria-hidden />
        等待二次验证
        <Badge variant="outline">接口待实现</Badge>
      </div>
      <p className="text-xs leading-relaxed text-muted-foreground">
        密码校验已通过，还需要完成二次验证（{names.join(" / ")}）。相关后端接口本轮尚未开放。
      </p>
      <Button type="button" variant="outline" size="sm" className="mt-3" onClick={onBack}>
        返回密码登录
      </Button>
    </div>
  );
}

/** 待实现登录方式的提示块。 */
function PendingLogin({
  title,
  description,
  extra,
}: {
  title: string;
  description: string;
  extra?: React.ReactNode;
}) {
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-dashed p-4 text-sm">
        <div className="mb-1 flex items-center gap-2 font-medium">
          <KeyRound className="size-4 text-muted-foreground" aria-hidden />
          {title}
          <Badge variant="outline">接口待实现</Badge>
        </div>
        <p className="text-xs leading-relaxed text-muted-foreground">{description}</p>
      </div>
      {extra}
      <Button type="button" disabled>
        暂不可用
      </Button>
    </div>
  );
}

/** 登录页路由。 */
export default LoginPage;
