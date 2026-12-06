"use client";

// MCP 令牌管理（仅管理员）：列出、创建与吊销。
//
// 对应接口：
//   GET  /api/v1/mcp-tokens          列出令牌
//   POST /api/v1/mcp-tokens          创建令牌（明文只在响应里出现一次）
//   POST /api/v1/mcp-tokens/:id/revoke 吊销令牌
//
// 库里只存令牌摘要，所以创建后必须由管理员自己复制保存明文，
// 页面用一次性对话框强调这一点；对话框里同时给出可直接粘贴的客户端配置 JSON。

import { useCallback, useEffect, useMemo, useState } from "react";
import { Copy, KeyRound, Loader2, Plus, ShieldOff } from "lucide-react";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { apiGet, apiPost, errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { formatDateTime } from "@/lib/format";
import type { MCPToken, MCPTokenCreatedResponse, MCPTokenListResponse } from "@/lib/types";

/** 令牌管理主体。 */
function McpTokensAdmin() {
  const [tokens, setTokens] = useState<MCPToken[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  // created 保存刚创建的令牌明文：只在对话框里显示一次。
  const [created, setCreated] = useState<MCPTokenCreatedResponse | null>(null);

  const fetchTokens = useCallback(async (): Promise<MCPToken[]> => {
    const response = await apiGet<MCPTokenListResponse>("/mcp-tokens");
    return response.items ?? [];
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setTokens(await fetchTokens());
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, [fetchTokens]);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const data = await fetchTokens();
        if (active) setTokens(data);
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [fetchTokens]);

  /** 创建令牌：成功后展示明文一次。 */
  const submitCreate = useCallback(async () => {
    const trimmed = name.trim();
    if (!trimmed) {
      toast.error("请填写令牌名称");
      return;
    }
    setSubmitting(true);
    try {
      const response = await apiPost<MCPTokenCreatedResponse>("/mcp-tokens", { name: trimmed });
      setCreated(response);
      setCreateOpen(false);
      setName("");
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }, [load, name]);

  /** 吊销令牌。 */
  const revoke = useCallback(
    async (token: MCPToken) => {
      setSubmitting(true);
      try {
        await apiPost(`/mcp-tokens/${token.id}/revoke`);
        toast.success(`令牌「${token.name}」已吊销`);
        await load();
      } catch (error) {
        toast.error(errorMessage(error));
      } finally {
        setSubmitting(false);
      }
    },
    [load],
  );

  /** 复制文本到剪贴板。 */
  const copy = useCallback(async (text: string, label: string) => {
    const ok = await copyText(text);
    if (ok) {
      toast.success(`${label}已复制到剪贴板`);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }, []);

  /**
   * 客户端配置片段：可直接粘进 MCP 客户端的配置文件。
   *
   * 地址优先用后端给的 PUBLIC_ORIGIN（对外固定域名），
   * 后端没给时退回到当前页面来源 + /mcp。
   */
  const clientConfig = useMemo(() => {
    if (!created) return "";
    const url =
      created.mcp_url ||
      (typeof window !== "undefined" ? `${window.location.origin}/mcp` : "");
    return JSON.stringify(
      {
        mcpServers: {
          diting: {
            url,
            headers: {
              Authorization: `Bearer ${created.token}`,
            },
          },
        },
      },
      null,
      2,
    );
  }, [created]);

  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-4">
            <div>
              <CardTitle>MCP 令牌</CardTitle>
              <CardDescription>
                令牌等价于外部客户端的钥匙，用于 MCP 接入。吊销后立即失效，无法恢复。
              </CardDescription>
            </div>
            <Button onClick={() => setCreateOpen(true)} disabled={loading || submitting}>
              <Plus className="size-4" />
              创建令牌
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead>前缀</TableHead>
                  <TableHead>创建者</TableHead>
                  <TableHead>最近使用</TableHead>
                  <TableHead>创建时间</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {tokens.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-muted-foreground">
                      还没有 MCP 令牌。
                    </TableCell>
                  </TableRow>
                ) : (
                  tokens.map((token) => (
                    <TableRow key={token.id}>
                      <TableCell className="font-medium">{token.name}</TableCell>
                      <TableCell className="font-mono text-xs">{token.prefix}…</TableCell>
                      <TableCell>{token.creator || "-"}</TableCell>
                      <TableCell>
                        {token.last_used_at ? formatDateTime(token.last_used_at) : "从未使用"}
                      </TableCell>
                      <TableCell>{formatDateTime(token.created_at)}</TableCell>
                      <TableCell>
                        {token.revoked ? (
                          <Badge className="bg-red-500/15 text-red-600 dark:text-red-400">已吊销</Badge>
                        ) : (
                          <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                            有效
                          </Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        {token.revoked ? (
                          <span className="text-muted-foreground text-xs">-</span>
                        ) : (
                          <Button
                            variant="outline"
                            size="sm"
                            disabled={submitting}
                            onClick={() => void revoke(token)}
                          >
                            {submitting ? (
                              <Loader2 className="size-4 animate-spin" />
                            ) : (
                              <ShieldOff className="size-4" />
                            )}
                            吊销
                          </Button>
                        )}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* 创建令牌对话框 */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>创建 MCP 令牌</DialogTitle>
            <DialogDescription>
              令牌明文只在创建时显示一次，关闭后无法再次查看，请立即复制保存。
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2">
            <Label htmlFor="token-name">名称</Label>
            <Input
              id="token-name"
              value={name}
              placeholder="例如：CI 流水线"
              onChange={(event) => setName(event.target.value)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              取消
            </Button>
            <Button disabled={submitting} onClick={() => void submitCreate()}>
              {submitting ? <Loader2 className="size-4 animate-spin" /> : <KeyRound className="size-4" />}
              创建
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 一次性展示明文 */}
      <Dialog open={created !== null} onOpenChange={(open) => !open && setCreated(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>令牌已创建</DialogTitle>
            <DialogDescription>这是明文的唯一一次显示，请复制后妥善保存。</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-2">
            <Label>令牌明文</Label>
            <div className="flex items-center gap-2">
              <code className="bg-muted flex-1 break-all rounded-md p-3 font-mono text-sm">
                {created?.token}
              </code>
              <Button
                variant="outline"
                size="icon"
                title="复制令牌明文"
                onClick={() => void copy(created?.token ?? "", "令牌")}
              >
                <Copy className="size-4" />
              </Button>
            </div>
          </div>
          <div className="flex flex-col gap-2">
            <Label>客户端配置（JSON）</Label>
            <div className="flex items-start gap-2">
              <pre className="bg-muted max-h-64 flex-1 overflow-auto rounded-md p-3 font-mono text-xs">
                {clientConfig}
              </pre>
              <Button
                variant="outline"
                size="icon"
                title="复制客户端配置"
                onClick={() => void copy(clientConfig, "客户端配置")}
              >
                <Copy className="size-4" />
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              把这段 JSON 合并进 MCP 客户端的配置文件（如 claude_desktop_config.json、
              .cursor/mcp.json 等）即可接入。
            </p>
          </div>
          <DialogFooter>
            <Button onClick={() => setCreated(null)}>我已保存</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** MCP 令牌管理页。 */
export default function McpTokensPage() {
  return (
    <Protected>
      <McpTokensAdmin />
    </Protected>
  );
}
