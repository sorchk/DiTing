"use client";

// 用户管理（仅管理员）：列表、创建、编辑、重置密码、启用/停用。
//
// 对应接口：GET/POST /api/v1/users、PATCH /users/{id}、POST /users/{id}/reset-password。

import { useCallback, useEffect, useState } from "react";
import { KeyRound, Loader2, Pencil, Plus, UserPlus } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { apiGet, apiPatch, apiPost, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type {
  CreateUserPayload,
  ResetPasswordResponse,
  SessionUser,
  UpdateUserPayload,
  UserListResponse,
} from "@/lib/types";

/** 角色选项。 */
const ROLE_ITEMS: Record<string, string> = {
  user: "普通用户",
  admin: "管理员",
};

/** 用户管理主体。 */
function UsersAdmin() {
  const [users, setUsers] = useState<SessionUser[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [editing, setEditing] = useState<SessionUser | null>(null);
  const [temporaryPassword, setTemporaryPassword] = useState<{ user: string; password: string } | null>(
    null,
  );

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const response = await apiGet<UserListResponse>("/users");
      setUsers(response.items ?? []);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const response = await apiGet<UserListResponse>("/users");
        if (active) setUsers(response.items ?? []);
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, []);

  async function handleCreate(payload: CreateUserPayload) {
    setSubmitting(true);
    try {
      await apiPost("/users", payload);
      toast.success("用户已创建");
      setCreateOpen(false);
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleUpdate(id: string, payload: UpdateUserPayload) {
    setSubmitting(true);
    try {
      await apiPatch(`/users/${id}`, payload);
      toast.success("用户信息已更新");
      setEditing(null);
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleResetPassword(user: SessionUser) {
    setSubmitting(true);
    try {
      const response = await apiPost<ResetPasswordResponse>(`/users/${user.id}/reset-password`);
      setTemporaryPassword({ user: user.username, password: response.temporary_password });
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleToggleActive(user: SessionUser) {
    await handleUpdate(user.id, { is_active: !user.is_active });
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">用户管理</h1>
          <p className="text-sm text-muted-foreground">
            创建账号、调整角色、重置密码与启用状态。
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)}>
          <Plus className="size-4" aria-hidden />
          新建用户
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">账号列表</CardTitle>
          <CardDescription>共 {users.length} 个账号。</CardDescription>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="space-y-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>用户名</TableHead>
                    <TableHead>显示名</TableHead>
                    <TableHead>邮箱</TableHead>
                    <TableHead className="w-24">角色</TableHead>
                    <TableHead className="w-24">状态</TableHead>
                    <TableHead className="w-40">最近登录</TableHead>
                    <TableHead className="w-56">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {users.map((user) => (
                    <TableRow key={user.id}>
                      <TableCell className="font-mono text-xs">{user.username}</TableCell>
                      <TableCell>{user.display_name || "-"}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">{user.email || "-"}</TableCell>
                      <TableCell>
                        <Badge variant="outline">
                          {user.role === "admin" ? "管理员" : "普通用户"}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        {user.is_active ? (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                            已启用
                          </Badge>
                        ) : (
                          <Badge variant="secondary">已停用</Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDateTime(user.last_login_at)}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          <Button
                            variant="outline"
                            size="xs"
                            onClick={() => setEditing(user)}
                          >
                            <Pencil className="size-3.5" aria-hidden />
                            编辑
                          </Button>
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={submitting}
                            onClick={() => void handleResetPassword(user)}
                          >
                            <KeyRound className="size-3.5" aria-hidden />
                            重置密码
                          </Button>
                          <Button
                            variant="ghost"
                            size="xs"
                            disabled={submitting}
                            onClick={() => void handleToggleActive(user)}
                          >
                            {user.is_active ? "停用" : "启用"}
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </CardContent>
      </Card>

      <CreateUserDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        submitting={submitting}
        onSubmit={handleCreate}
      />

      <EditUserDialog
        user={editing}
        onOpenChange={(open) => !open && setEditing(null)}
        submitting={submitting}
        onSubmit={handleUpdate}
      />

      <Dialog open={temporaryPassword !== null} onOpenChange={(open) => !open && setTemporaryPassword(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>临时密码已生成</DialogTitle>
            <DialogDescription>
              请立即复制并转交给用户 {temporaryPassword?.user}，该密码只显示这一次。
            </DialogDescription>
          </DialogHeader>
          <div className="rounded-md border bg-muted/50 p-4 font-mono text-sm break-all">
            {temporaryPassword?.password}
          </div>
          <DialogFooter>
            <Button
              onClick={() => {
                if (temporaryPassword) {
                  void navigator.clipboard?.writeText(temporaryPassword.password);
                  toast.success("已复制到剪贴板");
                }
              }}
            >
              复制
            </Button>
            <Button variant="outline" onClick={() => setTemporaryPassword(null)}>
              我已保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** 创建用户对话框。 */
function CreateUserDialog({
  open,
  onOpenChange,
  submitting,
  onSubmit,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  submitting: boolean;
  onSubmit: (payload: CreateUserPayload) => Promise<void>;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("user");

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await onSubmit({
      username: username.trim(),
      password,
      display_name: displayName.trim() || undefined,
      email: email.trim() || undefined,
      role: role === "admin" ? "admin" : "user",
    });
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>新建用户</DialogTitle>
          <DialogDescription>创建后请把初始密码交给用户，用户登录后需自行修改密码。</DialogDescription>
        </DialogHeader>
        <form className="space-y-4" onSubmit={handleSubmit}>
          <div className="space-y-2">
            <Label htmlFor="new-username">用户名</Label>
            <Input
              id="new-username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="仅小写字母、数字与下划线"
              required
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="new-password">初始密码</Label>
            <Input
              id="new-password"
              type="text"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="至少 8 位"
              required
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="new-display-name">显示名</Label>
              <Input
                id="new-display-name"
                value={displayName}
                onChange={(event) => setDisplayName(event.target.value)}
                placeholder="可选"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="new-email">邮箱</Label>
              <Input
                id="new-email"
                type="email"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="可选"
              />
            </div>
          </div>
          <div className="space-y-2">
            <Label htmlFor="new-role">角色</Label>
            <Select items={ROLE_ITEMS} value={role} onValueChange={(value) => setRole((value as string) ?? "user")}>
              <SelectTrigger id="new-role" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="user">普通用户</SelectItem>
                <SelectItem value="admin">管理员</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button type="submit" disabled={submitting}>
              {submitting ? <Loader2 className="size-4 animate-spin" aria-hidden /> : <UserPlus className="size-4" aria-hidden />}
              创建
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** 编辑用户对话框。 */
function EditUserDialog({
  user,
  onOpenChange,
  submitting,
  onSubmit,
}: {
  user: SessionUser | null;
  onOpenChange: (open: boolean) => void;
  submitting: boolean;
  onSubmit: (id: string, payload: UpdateUserPayload) => Promise<void>;
}) {
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("user");
  const [loadedFor, setLoadedFor] = useState<string | null>(null);

  // 打开时把当前值同步到表单（用 loadedFor 避免每次渲染都重置用户输入）。
  if (user && loadedFor !== user.id) {
    setLoadedFor(user.id);
    setDisplayName(user.display_name ?? "");
    setEmail(user.email ?? "");
    setRole(user.role);
  }

  async function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!user) return;
    await onSubmit(user.id, {
      display_name: displayName.trim(),
      email: email.trim(),
      role: role === "admin" ? "admin" : "user",
    });
  }

  return (
    <Dialog open={user !== null} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>编辑用户 {user?.username}</DialogTitle>
          <DialogDescription>修改显示名、邮箱与角色。</DialogDescription>
        </DialogHeader>
        <form className="space-y-4" onSubmit={handleSubmit}>
          <div className="space-y-2">
            <Label htmlFor="edit-display-name">显示名</Label>
            <Input
              id="edit-display-name"
              value={displayName}
              onChange={(event) => setDisplayName(event.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="edit-email">邮箱</Label>
            <Input
              id="edit-email"
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="edit-role">角色</Label>
            <Select items={ROLE_ITEMS} value={role} onValueChange={(value) => setRole((value as string) ?? "user")}>
              <SelectTrigger id="edit-role" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="user">普通用户</SelectItem>
                <SelectItem value="admin">管理员</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button type="submit" disabled={submitting}>
              {submitting ? <Loader2 className="size-4 animate-spin" aria-hidden /> : null}
              保存
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** 用户管理页。 */
export default function UsersAdminPage() {
  return (
    <Protected adminOnly>
      <UsersAdmin />
    </Protected>
  );
}
