"use client";

// 登录页：密码登录已接入后端，OTP / Passkey / 恢复码登录待后端路由就绪。

import { useState } from "react";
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
import { errorMessage, apiPost } from "@/lib/api";
import type { SessionUser } from "@/lib/types";

/** 登录方式。 */
type LoginTab = "password" | "otp" | "passkey" | "recovery";

/** 登录页。 */
function LoginPage() {
  const router = useRouter();
  const { setUser } = useAuth();

  const [tab, setTab] = useState<LoginTab>("password");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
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
      const user = await apiPost<SessionUser>("/auth/login", {
        username: username.trim(),
        password,
      });
      setUser(user);
      toast.success("登录成功");
      router.replace(user.must_change_password ? "/profile" : "/search");
    } catch (error) {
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
              <CardDescription>使用系统账号登录谛听。</CardDescription>
            </CardHeader>
            <CardContent>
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
                </TabsContent>

                <TabsContent value="otp" className="space-y-4">
                  <PendingLogin
                    title="OTP 登录"
                    description="输入绑定设备上的动态口令完成二次校验。后端 /auth/login/otp 路由尚未实现。"
                  />
                </TabsContent>

                <TabsContent value="passkey" className="space-y-4">
                  <PendingLogin
                    title="Passkey 登录"
                    description="使用平台认证器（WebAuthn）免密登录。后端 /auth/login/passkey 路由尚未实现。"
                  />
                </TabsContent>

                <TabsContent value="recovery" className="space-y-4">
                  <PendingLogin
                    title="恢复码登录"
                    description="使用一次性恢复码登录。后端 /auth/login/recovery 路由尚未实现。"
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
