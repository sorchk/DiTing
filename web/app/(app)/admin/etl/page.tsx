"use client";

// 同步运维（仅管理员）：数据源同步状态、手动触发同步、向量回填进度。
//
// 对应接口：
//   GET  /api/v1/etl/sources             列出数据源及同步状态
//   POST /api/v1/etl/sources/:name/sync  手动触发某个来源的同步（异步）
//   GET  /api/v1/etl/sources/:name/records 查询某个来源已入库的漏洞明细
//   GET  /api/v1/etl/backfill            查询向量回填进度

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Loader2, Play, RefreshCw } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { formatDateTime } from "@/lib/format";
import type {
  BackfillProgressResponse,
  ETLSourcesResponse,
  ETLSyncAcceptedResponse,
} from "@/lib/types";
import { SourceRecordsDialog } from "./source-records-dialog";

/** 同步状态文案。 */
const SYNC_STATUS_LABELS: Record<string, string> = {
  ok: "成功",
  failed: "失败",
  running: "运行中",
  skipped: "已跳过",
};

/** 同步状态样式。 */
const SYNC_STATUS_CLASSES: Record<string, string> = {
  ok: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  failed: "bg-red-500/15 text-red-600 dark:text-red-400",
  running: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
  skipped: "bg-muted text-muted-foreground",
};

/** 取文案，未知取值回退到原值。 */
function labelOf(map: Record<string, string>, key: string): string {
  return map[key] ?? (key || "-");
}

/** 同步运维页主体。 */
function EtlAdmin() {
  const [sources, setSources] = useState<ETLSourcesResponse["items"]>([]);
  const [backfill, setBackfill] = useState<BackfillProgressResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [triggering, setTriggering] = useState<string | null>(null);
  // 当前查看明细的来源；点「累计条数」打开明细窗口。
  const [recordsSource, setRecordsSource] = useState<string | null>(null);

  // 只取数据，不改状态：状态更新放在调用方，这样首屏加载可以在 effect 里
  // 避免同步 setState（React 会警告级联渲染）。
  const fetchOps = useCallback(async () => {
    const [sourceResponse, backfillResponse] = await Promise.all([
      apiGet<ETLSourcesResponse>("/etl/sources"),
      apiGet<BackfillProgressResponse>("/etl/backfill"),
    ]);
    return { sources: sourceResponse.items ?? [], backfill: backfillResponse };
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchOps();
      setSources(data.sources);
      setBackfill(data.backfill);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, [fetchOps]);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const data = await fetchOps();
        if (active) {
          setSources(data.sources);
          setBackfill(data.backfill);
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
  }, [fetchOps]);

  // 同步是异步的：触发后过一会儿状态才会变，因此定期刷新观察进度。
  useEffect(() => {
    const timer = setInterval(() => {
      void apiGet<ETLSourcesResponse>("/etl/sources")
        .then((response) => setSources(response.items ?? []))
        .catch(() => {
          /* 轮询失败不打扰用户，下一次手动刷新即可 */
        });
    }, 10000);
    return () => clearInterval(timer);
  }, []);

  async function handleTrigger(source: string) {
    setTriggering(source);
    try {
      await apiPost<ETLSyncAcceptedResponse>(`/etl/sources/${source}/sync`);
      toast.success(`已触发 ${source} 同步，进度见下表`);
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setTriggering(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">同步运维</h1>
          <p className="text-sm text-muted-foreground">
            查看漏洞数据源的同步状态，手动触发同步，并跟踪向量回填进度。
          </p>
        </div>
        <Button variant="outline" onClick={() => void load()} disabled={loading}>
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
          <CardTitle className="text-base">数据源</CardTitle>
          <CardDescription>
            手动触发是异步的：接口立即返回，同步在后台执行，完成后状态自动更新。
          </CardDescription>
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
                    <TableHead>来源</TableHead>
                    <TableHead className="w-24">启用</TableHead>
                    <TableHead className="w-28">最近状态</TableHead>
                    <TableHead className="w-40">最近开始</TableHead>
                    <TableHead className="w-40">最近成功</TableHead>
                    <TableHead className="w-32">累计条数</TableHead>
                    <TableHead className="w-48">最近一次</TableHead>
                    <TableHead className="w-28">操作</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {sources.map((source) => (
                    <TableRow key={source.source}>
                      <TableCell className="font-mono text-xs">{source.source}</TableCell>
                      <TableCell>
                        {source.enabled ? (
                          <Badge variant="outline">已启用</Badge>
                        ) : (
                          <Badge variant="secondary">已停用</Badge>
                        )}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="secondary"
                          className={
                            SYNC_STATUS_CLASSES[source.last_status] ?? SYNC_STATUS_CLASSES.skipped
                          }
                        >
                          {source.running
                            ? SYNC_STATUS_LABELS.running
                            : labelOf(SYNC_STATUS_LABELS, source.last_status)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDateTime(source.last_started_at)}
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDateTime(source.last_success_at)}
                      </TableCell>
                      <TableCell className="tabular-nums">
                        <Button
                          variant="link"
                          size="xs"
                          className="h-auto p-0 tabular-nums"
                          title={`查看 ${source.source} 已入库明细`}
                          onClick={() => setRecordsSource(source.source)}
                        >
                          {source.records_total.toLocaleString("zh-CN")}
                        </Button>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {source.recent_run ? (
                          <span className="tabular-nums">
                            抓取 {source.recent_run.fetched} / 入库 {source.recent_run.upserted}
                            {source.recent_run.failed > 0 ? ` / 失败 ${source.recent_run.failed}` : ""}
                          </span>
                        ) : (
                          "-"
                        )}
                      </TableCell>
                      <TableCell>
                        <Button
                          variant="outline"
                          size="xs"
                          disabled={!source.enabled || source.running || triggering !== null}
                          onClick={() => void handleTrigger(source.source)}
                        >
                          {triggering === source.source ? (
                            <Loader2 className="size-3.5 animate-spin" aria-hidden />
                          ) : (
                            <Play className="size-3.5" aria-hidden />
                          )}
                          {source.running ? "同步中" : "同步"}
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}

          {sources.some((source) => source.last_error) ? (
            <div className="mt-4 flex items-start gap-2 rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm">
              <AlertTriangle className="mt-0.5 size-4 shrink-0 text-red-600" aria-hidden />
              <div className="space-y-1">
                {sources
                  .filter((source) => source.last_error)
                  .map((source) => (
                    <p key={source.source} className="text-xs">
                      <span className="font-medium">{source.source}</span>：
                      {source.last_error}
                    </p>
                  ))}
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">向量回填</CardTitle>
          <CardDescription>
            语义检索依赖漏洞向量；回填未完成时语义检索会自动降级为纯工程检索。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {backfill ? (
            <div className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-md border p-3">
                  <p className="text-xs text-muted-foreground">已嵌入</p>
                  <p className="text-xl font-semibold tabular-nums">
                    {backfill.embedded.toLocaleString("zh-CN")}
                  </p>
                </div>
                <div className="rounded-md border p-3">
                  <p className="text-xs text-muted-foreground">待处理</p>
                  <p className="text-xl font-semibold tabular-nums">
                    {backfill.pending.toLocaleString("zh-CN")}
                  </p>
                </div>
                <div className="rounded-md border p-3">
                  <p className="text-xs text-muted-foreground">处理中</p>
                  <p className="text-xl font-semibold tabular-nums">
                    {backfill.processing.toLocaleString("zh-CN")}
                  </p>
                </div>
                <div className="rounded-md border p-3">
                  <p className="text-xs text-muted-foreground">失败</p>
                  <p className="text-xl font-semibold tabular-nums">
                    {backfill.failed.toLocaleString("zh-CN")}
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-sm text-muted-foreground">
                <Badge variant={backfill.ready ? "outline" : "secondary"}>
                  {backfill.ready ? "回填已完成" : "回填进行中"}
                </Badge>
                <span>
                  模型 {backfill.model || "-"} / 维度 {backfill.dim || "-"}
                </span>
              </div>
            </div>
          ) : loading ? (
            <Skeleton className="h-24 w-full" />
          ) : (
            <p className="text-sm text-muted-foreground">回填进度不可用。</p>
          )}
        </CardContent>
      </Card>

      {/* 明细窗口按来源 key 重建，切换来源时内部状态（关键字、页码）自然重置。 */}
      {recordsSource ? (
        <SourceRecordsDialog
          key={recordsSource}
          source={recordsSource}
          onClose={() => setRecordsSource(null)}
        />
      ) : null}
    </div>
  );
}

/** 同步运维页。 */
export default function EtlAdminPage() {
  return (
    <Protected>
      <EtlAdmin />
    </Protected>
  );
}
