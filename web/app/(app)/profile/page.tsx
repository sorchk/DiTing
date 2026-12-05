"use client";

// 个人中心：账号信息、修改密码、OTP / Passkey / 恢复码管理。
//
// 后端已实现 POST /profile/password（自助改密，含强制改密场景）；
// OTP、Passkey、恢复码的接口尚未实现，这里只给出结构与说明。

import { useState } from "react";
import { KeyRound, Loader2, ShieldAlert } from "lucide-react";
import { toast } from "sonner";

import { useAuth } from "@/components/auth-provider";
import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { apiPost, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";

/** 个人中心主体。 */
function ProfileContent() {
  const { user, refresh } = useAuth();

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);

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
      await apiPost("/profile/password", {
        current_password: currentPassword,
        new_password: newPassword,
      });
      toast.success("密码已更新");
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      await refresh();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  if (!user) return null;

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
          <CardDescription>账号信息由管理员维护，如需修改请联系系统管理员。</CardDescription>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <dt className="text-xs text-muted-foreground">用户名</dt>
              <dd className="mt-1 font-mono text-sm">{user.username}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">显示名称</dt>
              <dd className="mt-1 text-sm">{user.display_name || "-"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">邮箱</dt>
              <dd className="mt-1 text-sm">{user.email || "-"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">角色</dt>
              <dd className="mt-1">
                <Badge variant="outline">{user.role === "admin" ? "管理员" : "普通用户"}</Badge>
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">OTP 已启用</dt>
              <dd className="mt-1 text-sm">{user.otp_enabled ? "是" : "否"}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">最近登录</dt>
              <dd className="mt-1 text-sm">{formatDateTime(user.last_login_at)}</dd>
            </div>
          </dl>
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
              <TabsTrigger value="passkey">Passkey</TabsTrigger>
              <TabsTrigger value="recovery">恢复码</TabsTrigger>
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

            <TabsContent value="otp">
              <PendingSecurity
                title="OTP 二次验证"
                description="绑定 TOTP 设备后可用动态口令完成二次校验，也可作为 Passkey 之外的备用登录方式。"
                endpoints={[
                  { method: "POST", path: "/profile/otp/setup", note: "生成密钥与二维码" },
                  { method: "POST", path: "/profile/otp/enable", note: "校验并启用" },
                  { method: "DELETE", path: "/profile/otp", note: "解绑" },
                ]}
              />
            </TabsContent>

            <TabsContent value="passkey">
              <PendingSecurity
                title="Passkey 免密登录"
                description="使用平台认证器（WebAuthn）创建免密凭据，登录时无需输入密码。"
                endpoints={[
                  { method: "GET", path: "/profile/passkeys", note: "列出已注册凭据" },
                  { method: "POST", path: "/profile/passkeys", note: "注册新凭据" },
                  { method: "DELETE", path: "/profile/passkeys/:id", note: "删除凭据" },
                ]}
              />
            </TabsContent>

            <TabsContent value="recovery">
              <PendingSecurity
                title="恢复码"
                description="生成一次性恢复码，在无法使用密码与 OTP 时用于恢复账号访问。"
                endpoints={[
                  { method: "POST", path: "/profile/recovery-codes", note: "重新生成恢复码" },
                ]}
              />
            </TabsContent>
          </Tabs>
        </CardContent>
      </Card>
    </div>
  );
}

/** 安全设置中尚未实现的功能占位。 */
function PendingSecurity({
  title,
  description,
  endpoints,
}: {
  title: string;
  description: string;
  endpoints: { method: string; path: string; note?: string }[];
}) {
  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-dashed p-4 text-sm">
        <p className="font-medium">{title}</p>
        <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{description}</p>
      </div>
      <ul className="divide-y rounded-md border text-sm">
        {endpoints.map((endpoint) => (
          <li
            key={`${endpoint.method} ${endpoint.path}`}
            className="flex flex-wrap items-center gap-3 px-3 py-2"
          >
            <Badge variant="secondary" className="font-mono text-xs">
              {endpoint.method}
            </Badge>
            <code className="font-mono text-xs">{endpoint.path}</code>
            {endpoint.note ? (
              <span className="text-xs text-muted-foreground">{endpoint.note}</span>
            ) : null}
          </li>
        ))}
      </ul>
      <Badge variant="outline">接口待实现</Badge>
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
