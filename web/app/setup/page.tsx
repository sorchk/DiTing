"use client";

// 系统初始化页：创建唯一的系统账号（显示名、密码、初始化令牌）。
//
// 后端契约（单用户模式）：
//   POST /api/v1/setup → 201 {ok:true, must_change_password:true}
//                       409 {error:{code:"setup_already_completed"}}
//
// 初始化成功后进入个人中心修改初始密码。

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Loader2, ShieldCheck, UserPlus } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, apiGet, apiPost, errorMessage } from "@/lib/api";
import type { SessionUser, SetupResponse } from "@/lib/types";

/** 默认显示名。 */
const DEFAULT_DISPLAY_NAME = "DiTing";

/** 初始化页。 */
function SetupPage() {
  const router = useRouter();
  const { setUser } = useAuth();

  const [displayName, setDisplayName] = useState(DEFAULT_DISPLAY_NAME);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [bootstrapToken, setBootstrapToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  /** 系统已经初始化过时置位，页面展示「直接登录」提示。 */
  const [alreadyCompleted, setAlreadyCompleted] = useState(false);

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting) return;

    if (!displayName.trim()) {
      toast.error("请输入显示名");
      return;
    }
    if (password.length < 8) {
      toast.error("密码至少 8 位");
      return;
    }
    if (password !== confirmPassword) {
      toast.error("两次输入的密码不一致");
      return;
    }

    setSubmitting(true);
    try {
      await apiPost<SetupResponse>("/setup", {
        password,
        display_name: displayName.trim(),
        bootstrap_token: bootstrapToken.trim() || undefined,
      });
      toast.success("系统已初始化，请设置新的登录密码");
      // 初始化接口通常会一并下发会话 Cookie；拿不到会话时回落到登录页。
      try {
        const me = await apiGet<SessionUser>("/auth/me");
        setUser(me);
        router.push("/profile");
      } catch {
        router.push("/login");
      }
    } catch (error) {
      if (error instanceof ApiError && error.code === "setup_already_completed") {
        setAlreadyCompleted(true);
        return;
      }
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <div className="w-full max-w-md space-y-6">
        <div className="flex items-center justify-center gap-2 text-lg font-semibold">
          <ShieldCheck className="size-5" aria-hidden />
          谛听 DiTing
        </div>

        {alreadyCompleted ? (
          <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
            <p className="font-medium">系统已初始化</p>
            <p className="mt-1 text-xs text-muted-foreground">
              系统已经完成初始化，
              <Link href="/login" className="mx-1 underline underline-offset-4">
                直接登录
              </Link>
              即可。
            </p>
          </div>
        ) : null}

        <Card>
          <CardHeader>
            <CardTitle className="text-xl">初始化系统</CardTitle>
            <CardDescription>
              单用户模式：这里创建的是系统唯一的账号，用于登录谛听并管理配置。
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form className="space-y-4" onSubmit={handleSubmit}>
              <div className="space-y-2">
                <Label htmlFor="setup-display-name">显示名</Label>
                <Input
                  id="setup-display-name"
                  name="display_name"
                  value={displayName}
                  onChange={(event) => setDisplayName(event.target.value)}
                  placeholder={DEFAULT_DISPLAY_NAME}
                  autoFocus
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="setup-password">密码</Label>
                <Input
                  id="setup-password"
                  name="password"
                  type="password"
                  autoComplete="new-password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  placeholder="至少 8 位"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="setup-confirm-password">确认密码</Label>
                <Input
                  id="setup-confirm-password"
                  name="confirm_password"
                  type="password"
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(event) => setConfirmPassword(event.target.value)}
                  placeholder="再次输入密码"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="setup-bootstrap-token">初始化令牌</Label>
                <Input
                  id="setup-bootstrap-token"
                  name="bootstrap_token"
                  value={bootstrapToken}
                  onChange={(event) => setBootstrapToken(event.target.value)}
                  placeholder="服务端配置的初始化令牌（可选）"
                />
                <p className="text-xs text-muted-foreground">
                  若服务端未开启初始化令牌校验，可以留空。
                </p>
              </div>
              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden />
                ) : (
                  <UserPlus className="size-4" aria-hidden />
                )}
                初始化系统
              </Button>
            </form>
          </CardContent>
        </Card>

        <p className="text-center text-xs text-muted-foreground">
          系统已初始化？
          <Link href="/login" className="mx-1 underline underline-offset-4">
            返回登录
          </Link>
        </p>
      </div>
    </div>
  );
}

/** 初始化页路由。 */
export default SetupPage;
