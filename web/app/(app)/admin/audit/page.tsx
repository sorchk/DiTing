"use client";

// 审计日志（仅管理员）：只读查询登录、改密、令牌与数据源变更等审计事件。
//
// 对应接口：GET /api/v1/audit-logs（internal/api/handlers_audit.go）。
// 该接口只读——审计记录由业务动作产生，管理员也不能删除。

import { useCallback, useEffect, useState } from "react";
import { Loader2, RefreshCw, Search as SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { apiGet, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { AuditLogsResponse } from "@/lib/types";

/** 常用动作文案（后端 action 常量 → 中文）。 */
const ACTION_LABELS: Record<string, string> = {
  "auth.login": "登录",
  "auth.logout": "登出",
  "auth.password_change": "修改密码",
  "auth.profile_update": "更新资料",
  "auth.otp_enable": "启用两步验证",
  "auth.otp_disable": "关闭两步验证",
  "auth.passkey_register": "注册通行密钥",
  "auth.passkey_delete": "删除通行密钥",
  "auth.recovery_used": "使用恢复码",
  "auth.recovery_regenerate": "重置恢复码",
  "user.create": "创建用户",
  "user.update": "更新用户",
  "user.password_reset": "重置用户密码",
  "user.password_reset_cli": "命令行重置密码",
  "settings.update": "更新系统设置",
  "settings.test": "测试系统设置",
  "mcp.token_create": "创建 MCP 令牌",
  "mcp.token_revoke": "吊销 MCP 令牌",
  "mcp.tool_call": "MCP 工具调用",
  "etl.sync_start": "开始同步",
  "etl.sync_end": "同步完成",
  "etl.sync_failed": "同步失败",
  "etl.record_withdrawn": "漏洞撤回",
  "etl.record_rekey": "漏洞重新标识",
  "etl.record_merge": "漏洞合并",
};

/** 取文案，未知取值回退到原值。 */
function labelOf(map: Record<string, string>, key: string): string {
  return map[key] ?? key;
}

/** 查询表单状态。 */
interface AuditForm {
  action: string;
  from: string;
  to: string;
}

/** 初始表单状态。 */
const INITIAL_FORM: AuditForm = { action: "", from: "", to: "" };

/** 审计日志页主体。 */
function AuditAdmin() {
  const [form, setForm] = useState<AuditForm>(INITIAL_FORM);
  const [applied, setApplied] = useState<AuditForm>(INITIAL_FORM);
  const [result, setResult] = useState<AuditLogsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);

  // 只取数据，不改状态：状态更新放在调用方，这样首屏加载可以在 effect 里
  // 避免同步 setState（React 会警告级联渲染）。
  const fetchLogs = useCallback(async (nextForm: AuditForm, nextPage: number) => {
    return apiGet<AuditLogsResponse>("/audit-logs", {
      action: nextForm.action.trim() || undefined,
      from: nextForm.from ? new Date(nextForm.from).toISOString() : undefined,
      to: nextForm.to ? new Date(nextForm.to).toISOString() : undefined,
      page: nextPage,
      page_size: 50,
    });
  }, []);

  const load = useCallback(
    async (nextForm: AuditForm, nextPage: number) => {
      setLoading(true);
      try {
        const response = await fetchLogs(nextForm, nextPage);
        setResult(response);
        setApplied(nextForm);
        setPage(nextPage);
      } catch (error) {
        setResult(null);
        toast.error(errorMessage(error));
      } finally {
        setLoading(false);
      }
    },
    [fetchLogs],
  );

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const response = await fetchLogs(INITIAL_FORM, 1);
        if (active) {
          setResult(response);
          setApplied(INITIAL_FORM);
          setPage(1);
        }
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [fetchLogs]);

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void load(form, 1);
  }

  function handleReset() {
    setForm(INITIAL_FORM);
    void load(INITIAL_FORM, 1);
  }

  const total = result?.total ?? 0;
  const totalPages = result ? Math.max(1, Math.ceil(total / (result.page_size || 50))) : 1;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">审计日志</h1>
          <p className="text-sm text-muted-foreground">
            查询登录、改密、令牌与数据源变更等审计事件。审计记录只读，任何人都不能删除。
          </p>
        </div>
        <Button variant="outline" onClick={() => void load(applied, page)} disabled={loading}>
          {loading ? (
            <Loader2 className="size-4 animate-spin" aria-hidden />
          ) : (
            <RefreshCw className="size-4" aria-hidden />
          )}
          刷新
        </Button>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">查询条件</CardTitle>
          <CardDescription>按动作名与时间范围过滤；动作名留空表示不过滤。</CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleSubmit}>
            <div className="grid gap-4 sm:grid-cols-3">
              <div className="space-y-2">
                <Label htmlFor="audit-action">动作</Label>
                <Input
                  id="audit-action"
                  value={form.action}
                  onChange={(event) => setForm({ ...form, action: event.target.value })}
                  placeholder="例如 mcp.tool_call"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="audit-from">起始时间</Label>
                <Input
                  id="audit-from"
                  type="datetime-local"
                  value={form.from}
                  onChange={(event) => setForm({ ...form, from: event.target.value })}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="audit-to">结束时间</Label>
                <Input
                  id="audit-to"
                  type="datetime-local"
                  value={form.to}
                  onChange={(event) => setForm({ ...form, to: event.target.value })}
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={loading}>
                <SearchIcon className="size-4" aria-hidden />
                查询
              </Button>
              <Button type="button" variant="ghost" onClick={handleReset} disabled={loading}>
                重置
              </Button>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">审计事件</CardTitle>
          <CardDescription>{loading ? "查询中…" : `共 ${total} 条记录`}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {loading ? (
            <div className="space-y-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : result && result.items.length > 0 ? (
            <div className="overflow-x-auto rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead className="w-20">编号</TableHead>
                    <TableHead className="w-40">时间</TableHead>
                    <TableHead className="w-44">操作者</TableHead>
                    <TableHead className="w-36">动作</TableHead>
                    <TableHead className="w-36">令牌</TableHead>
                    <TableHead className="w-32">来源 IP</TableHead>
                    <TableHead>详情</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {result.items.map((entry) => (
                    <TableRow key={entry.id}>
                      <TableCell className="tabular-nums text-xs">{entry.id}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDateTime(entry.created_at)}
                      </TableCell>
                      <TableCell className="text-sm">{entry.username || "-"}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className="whitespace-nowrap">
                          {labelOf(ACTION_LABELS, entry.action)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {entry.token_name || "-"}
                      </TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {entry.ip || "-"}
                      </TableCell>
                      <TableCell className="max-w-md truncate font-mono text-xs text-muted-foreground">
                        {JSON.stringify(entry.detail ?? {})}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : result ? (
            <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground">
              没有符合条件的审计记录。
            </div>
          ) : (
            <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground">
              查询审计日志失败，请重试。
            </div>
          )}

          {result && result.items.length > 0 ? (
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">
                第 {result.page} / {totalPages} 页
              </span>
              <div className="flex gap-2">
                <Button
                  variant="outline"
                  size="sm"
                  disabled={result.page <= 1 || loading}
                  onClick={() => void load(applied, result.page - 1)}
                >
                  上一页
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={result.page >= totalPages || loading}
                  onClick={() => void load(applied, result.page + 1)}
                >
                  下一页
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}

/** 审计日志页。 */
export default function AuditAdminPage() {
  return (
    <Protected adminOnly>
      <AuditAdmin />
    </Protected>
  );
}
