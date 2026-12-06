"use client";

// 同步运维（仅管理员）：数据源同步状态、手动触发同步、向量回填进度。
//
// 对应接口：
//   GET  /api/v1/etl/sources             列出数据源及同步状态
//   POST /api/v1/etl/sources/:name/sync  手动触发某个来源的同步（异步）
//   POST /api/v1/etl/sources/:name/import 上传官方漏洞包并导入（同步，当前只有 CNNVD）
//   GET  /api/v1/etl/sources/:name/records 查询某个来源已入库的漏洞明细
//   GET  /api/v1/etl/backfill            查询向量回填进度

import { useCallback, useEffect, useRef, useState } from "react";
import type { ChangeEvent } from "react";
import { AlertTriangle, Loader2, Play, RefreshCw, Upload } from "lucide-react";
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
import { apiGet, apiPost, apiUpload, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type {
  BackfillProgressResponse,
  ETLImportResponse,
  ETLSourcesResponse,
  ETLSyncAcceptedResponse,
} from "@/lib/types";
import { ImportResultDialog } from "./import-result-dialog";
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

/** 把字节数格式化成便于阅读的字符串。 */
function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  let value = bytes;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

/** 同步运维页主体。 */
function EtlAdmin() {
  const [sources, setSources] = useState<ETLSourcesResponse["items"]>([]);
  const [backfill, setBackfill] = useState<BackfillProgressResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [triggering, setTriggering] = useState<string | null>(null);
  // 当前查看明细的来源；点「累计条数」打开明细窗口。
  const [recordsSource, setRecordsSource] = useState<string | null>(null);
  // 导入通道（当前是 CNNVD）：选文件 → 上传 → 展示结果。
  const fileInputRef = useRef<HTMLInputElement>(null);
  // importTarget 是本次导入的目标来源；选文件时才知道。
  const [importTarget, setImportTarget] = useState<string | null>(null);
  // importing 是正在导入的来源；null 表示当前没有导入在跑。
  const [importing, setImporting] = useState<string | null>(null);
  // importProgress 是上传进度（已上传字节 / 总字节）。
  const [importProgress, setImportProgress] = useState<{ loaded: number; total: number } | null>(null);
  // importResult 是最近一次导入的结果（弹窗展示）。
  const [importResult, setImportResult] = useState<ETLImportResponse | null>(null);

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

  // 打开文件选择框：先记住目标来源，文件选中后才知道往哪个源导入。
  function openImportPicker(source: string) {
    setImportTarget(source);
    fileInputRef.current?.click();
  }

  async function handleImportFiles(event: ChangeEvent<HTMLInputElement>) {
    const input = event.target;
    const files = Array.from(input.files ?? []);
    const source = importTarget;
    // 清空选中的文件：否则同一个文件第二次选不上。
    input.value = "";
    if (!source || files.length === 0) return;

    const formData = new FormData();
    files.forEach((file) => formData.append("files", file, file.name));

    const totalBytes = files.reduce((sum, file) => sum + file.size, 0);
    setImporting(source);
    setImportProgress({ loaded: 0, total: totalBytes });
    try {
      const result = await apiUpload<ETLImportResponse>(
        `/etl/sources/${source}/import`,
        formData,
        (loaded, total) => setImportProgress({ loaded, total }),
      );
      setImportResult(result);
      const failedFiles = result.files.filter((file) => file.error);
      if (failedFiles.length > 0) {
        toast.error(`导入完成，但有 ${failedFiles.length} 个文件失败，详见导入结果`);
      } else {
        toast.success(
          `导入完成：新增 ${result.inserted}，更新 ${result.updated}，失败 ${result.failed}`,
        );
      }
      await load();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setImporting(null);
      setImportProgress(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">同步运维</h1>
          <p className="text-sm text-muted-foreground">
            查看漏洞数据源的同步状态，手动触发同步或导入官方漏洞包，并跟踪向量回填进度。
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
            支持导入的来源（如 CNNVD）没有同步通道，改用「导入」按钮上传官方漏洞包。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {/* 隐藏的文件选择框：导入按钮共用一个。 */}
          <input
            ref={fileInputRef}
            type="file"
            accept=".xml,application/xml,text/xml"
            multiple
            className="hidden"
            onChange={(event) => void handleImportFiles(event)}
          />

          {importing ? (
            <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
              <p className="flex items-center gap-2">
                <Loader2 className="size-4 animate-spin" aria-hidden />
                正在导入 {importing} 的漏洞包，请勿关闭页面……
              </p>
              {importProgress && importProgress.total > 0 ? (
                <>
                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-amber-500/20">
                    <div
                      className="h-full bg-amber-500 transition-all"
                      style={{
                        width: `${Math.min(
                          100,
                          Math.round((importProgress.loaded / importProgress.total) * 100),
                        )}%`,
                      }}
                    />
                  </div>
                  <p className="mt-1 text-xs text-muted-foreground">
                    已上传 {formatBytes(importProgress.loaded)} / {formatBytes(importProgress.total)}
                  </p>
                </>
              ) : null}
            </div>
          ) : null}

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
                        {source.importable ? (
                          <Badge variant="outline" title="该来源靠手工导入官方漏洞包">
                            手工导入
                          </Badge>
                        ) : source.enabled ? (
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
                        {source.importable ? (
                          <Button
                            variant="outline"
                            size="xs"
                            disabled={importing !== null}
                            title={`上传 ${source.source} 官方漏洞包（.xml）并导入`}
                            onClick={() => openImportPicker(source.source)}
                          >
                            {importing === source.source ? (
                              <Loader2 className="size-3.5 animate-spin" aria-hidden />
                            ) : (
                              <Upload className="size-3.5" aria-hidden />
                            )}
                            {importing === source.source ? "导入中" : "导入"}
                          </Button>
                        ) : source.syncable ? (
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
                        ) : (
                          <span className="text-xs text-muted-foreground">-</span>
                        )}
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

      <ImportResultDialog result={importResult} onClose={() => setImportResult(null)} />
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
