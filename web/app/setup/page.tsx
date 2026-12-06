"use client";

// 初始化页：首次使用时为系统唯一用户设置密码。
//
// 单用户模式：没有用户名与角色之分，登录只需要密码。
// 初始化需要提供服务端打印的初始化令牌（diting setup-token）。

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { KeyRound, Loader2, ShieldCheck, UserRound } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, apiPost, errorMessage } from "@/lib/api";
import type { SetupResponse } from "@/lib/types";

/** 密码最小长度，与后端保持一致。 */
const MIN_PASSWORD_LENGTH = 8;

/** 初始化页。 */
function SetupPage() {
  const router = useRouter();

  const [displayName, setDisplayName] = useState("DiTing");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  // 系统已完成初始化时为真：提示用户直接登录。
  const [alreadyDone, setAlreadyDone] = useState(false);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    if (password.length < MIN_PASSWORD_LENGTH) {
      toast.error(`密码长度至少 ${MIN_PASSWORD_LENGTH} 位`);
      return;
    }
    if (password !== confirmPassword) {
      toast.error("两次输入的密码不一致");
      return;
    }
    if (!bootstrapToken.trim()) {
      toast.error("请填写初始化令牌");
      return;
    }

    setSubmitting(true);
    setAlreadyDone(false);
    try {
      const result = await apiPost<SetupResponse>("/setup", {
        password,
        display_name: displayName.trim() || "DiTing",
        bootstrap_token: bootstrapToken.trim(),
      });
      toast.success(`初始化完成，欢迎 ${result.username}`);
      router.replace("/login");
    } catch (error) {
      if (error instanceof ApiError && error.code === "setup_already_completed") {
        setAlreadyDone(true);
      }
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-sm space-y-6">
        <div className="space-y-1 text-center">
          <div className="flex items-center justify-center gap-2 font-semibold">
            <ShieldCheck className="size-5" aria-hidden />
            谛听 DiTing
          </div>
          <p className="text-sm text-muted-foreground">首次使用，请完成系统初始化。</p>
        </div>

        <Card>
          <CardHeader>
            <CardTitle className="text-xl">初始化系统</CardTitle>
            <CardDescription>
              设置系统唯一用户的密码。初始化完成后，日常登录只需输入密码。
            </CardDescription>
          </CardHeader>
          <CardContent>
            {alreadyDone ? (
              <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
                <p className="font-medium">系统已初始化</p>
                <p className="mt-1 text-xs text-muted-foreground">
                  请直接使用密码登录，无需再次初始化。
                </p>
                <Button size="sm" className="mt-2" render={<Link href="/login" />}>
                  前往登录
                </Button>
              </div>
            ) : null}

            <form className="space-y-4" onSubmit={handleSubmit}>
              <div className="space-y-2">
                <Label htmlFor="display-name">显示名称</Label>
                <Input
                  id="display-name"
                  value={displayName}
                  onChange={(event) => setDisplayName(event.target.value)}
                  placeholder="DiTing"
                />
                <p className="text-xs text-muted-foreground">
                  用于界面展示与审计记录，留空则使用 DiTing。
                </p>
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-password">密码</Label>
                <Input
                  id="setup-password"
                  type="password"
                  autoComplete="new-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder={`至少 ${MIN_PASSWORD_LENGTH} 位`}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-confirm-password">确认密码</Label>
                <Input
                  id="setup-confirm-password"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(event) => setConfirmPassword(event.target.value)}
                  placeholder="再次输入密码"
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="bootstrap-token">初始化令牌</Label>
                <Input
                  id="bootstrap-token"
                  value={bootstrapToken}
                  onChange={(event) => setBootstrapToken(event.target.value)}
                  placeholder="diting setup-token 打印的令牌"
                />
                <p className="text-xs text-muted-foreground">
                  在服务器上执行 <code className="rounded bg-muted px-1">diting setup-token</code> 获取。
                </p>
              </div>

              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden />
                ) : (
                  <KeyRound className="size-4" aria-hidden />
                )}
                完成初始化
              </Button>
            </form>
          </CardContent>
        </Card>

        <p className="flex items-center justify-center gap-1 text-center text-xs text-muted-foreground">
          <UserRound className="size-3" aria-hidden />
          系统为单用户模式，初始化后只有这一个身份。
        </p>
      </div>
    </div>
  );
}

/** 初始化页路由。 */
export default SetupPage;
