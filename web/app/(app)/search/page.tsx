"use client";

// 漏洞检索页：查询面板 + 结果表格 + 分页 + 增强状态指示。
//
// 数据来源：POST /api/v1/vulnerabilities/search（internal/api/handlers_search.go），
// 请求字段与 internal/search.Query 一致：software_name / version / keyword /
// id / source / sort / page / page_size / include_withdrawn /
// enable_semantic / enable_rerank。

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle, Loader2, RotateCcw, Search as SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { apiPost, errorMessage } from "@/lib/api";
import {
  DEGRADED_REASON_LABELS,
  ENHANCEMENT_STATUS_LABELS,
  SEVERITY_CLASSES,
  SEVERITY_LABELS,
  STATUS_LABELS,
  VERSION_MATCH_CLASSES,
  VERSION_MATCH_LABELS,
  formatCvss,
  formatDateTime,
  labelOf,
} from "@/lib/format";
import { primaryIdUrl, safeRefUrls, sourceDetailUrl, sourceLabel } from "@/lib/source-links";
import type { SearchItem, SearchResponse } from "@/lib/types";

/** 排序方式（与 internal/search 的 Sort* 常量一一对应）。 */
const SORT_ITEMS: Record<string, string> = {
  cvss: "CVSS 降序",
  published_desc: "发布时间降序",
  published_asc: "发布时间升序",
  type: "漏洞类型",
};

/**
 * 数据来源选项（与 vulnerability_sources.source 取值一致）。
 *
 * 全部来源用 "all" 占位：Base UI 的 Select 不接受空字符串作为选项值，
 * 提交时再把 "all" 还原成空串（表示不限来源）。
 */
const SOURCE_ITEMS: Record<string, string> = {
  all: "全部来源",
  cvelistv5: "CVE 列表（cvelistv5）",
  nvd: "NVD",
  osv: "OSV",
  avd: "阿里云漏洞库（AVD）",
  cnnvd: "CNNVD",
  cnvd: "CNVD",
};

/** 每页条数选项。 */
const PAGE_SIZE_ITEMS: Record<string, string> = {
  "20": "20 条/页",
  "50": "50 条/页",
  "100": "100 条/页",
};

/** 查询表单状态。 */
interface SearchForm {
  softwareName: string;
  version: string;
  keyword: string;
  /** 漏洞 ID 精准查询（CVE-/CNNVD-/CNVD-/GHSA- 等）。 */
  id: string;
  /** 数据来源（"all" 表示不限来源）。 */
  source: string;
  sort: string;
  pageSize: string;
  includeWithdrawn: boolean;
  /** 是否开启语义检索（M2-08）：未配置向量服务时后端降级为纯工程结果。 */
  enableSemantic: boolean;
  /** 是否开启重排（M3-01）：未配置重排服务时后端保留原排序并标记降级原因。 */
  enableRerank: boolean;
}

/** 初始表单状态。 */
const INITIAL_FORM: SearchForm = {
  softwareName: "",
  version: "",
  keyword: "",
  id: "",
  source: "all",
  sort: "published_desc",
  pageSize: "20",
  includeWithdrawn: false,
  enableSemantic: false,
  enableRerank: false,
};

/**
 * 把表单状态拼成检索请求体。
 *
 * 空字段一律省略（而不是传空串），后端据此判断"没填条件"。
 */
function buildSearchPayload(form: SearchForm, page: number) {
  return {
    software_name: form.softwareName.trim() || undefined,
    version: form.version.trim() || undefined,
    keyword: form.keyword.trim() || undefined,
    id: form.id.trim() || undefined,
    source: form.source === "all" ? undefined : form.source,
    sort: form.sort,
    page,
    page_size: Number(form.pageSize),
    include_withdrawn: form.includeWithdrawn,
    enable_semantic: form.enableSemantic,
    enable_rerank: form.enableRerank,
  };
}

/** 检索页主体。 */
function SearchWorkbench() {
  const [form, setForm] = useState<SearchForm>(INITIAL_FORM);
  const [applied, setApplied] = useState<SearchForm>(INITIAL_FORM);
  const [result, setResult] = useState<SearchResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [detail, setDetail] = useState<SearchItem | null>(null);

  const runSearch = useCallback(
    async (nextForm: SearchForm, nextPage: number) => {
      setLoading(true);
      try {
        const response = await apiPost<SearchResponse>(
          "/vulnerabilities/search",
          buildSearchPayload(nextForm, nextPage),
        );
        setResult(response);
        setApplied(nextForm);
      } catch (error) {
        setResult(null);
        toast.error(errorMessage(error));
      } finally {
        setLoading(false);
      }
    },
    [],
  );

  // 进页面先拉一次最近更新的漏洞：不填条件时也有内容可看。
  //
  // 注意：状态更新必须发生在 await 之后（不能同步调用 runSearch），
  // 否则会触发 react-hooks/set-state-in-effect 规则。
  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const response = await apiPost<SearchResponse>(
          "/vulnerabilities/search",
          buildSearchPayload(INITIAL_FORM, 1),
        );
        if (active) {
          setResult(response);
          setApplied(INITIAL_FORM);
        }
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      }
    })();

    return () => {
      active = false;
    };
  }, []);

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void runSearch(form, 1);
  }

  function handleReset() {
    setForm(INITIAL_FORM);
    void runSearch(INITIAL_FORM, 1);
  }

  function handlePageChange(nextPage: number) {
    void runSearch(applied, nextPage);
  }

  const total = result?.total ?? 0;
  const totalPages = result ? Math.max(1, Math.ceil(total / (result.page_size || 20))) : 1;

  // 详情弹窗里的钻取链接：主编号 → 权威详情页；各来源编号 → 来源详情页。
  const detailPrimaryUrl = detail ? primaryIdUrl(detail.primary_id) : null;
  const detailSources = detail?.sources ?? [];
  const detailRefUrls = safeRefUrls(detail?.ref_urls);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">漏洞检索</h1>
          <p className="text-sm text-muted-foreground">
            按软件名、版本、关键词、漏洞 ID 或数据来源检索漏洞情报，支持版本命中判定。
          </p>
        </div>
        {result ? (
          <Badge variant="outline" className="gap-1">
            增强状态：{labelOf(ENHANCEMENT_STATUS_LABELS, result.enhancement_status || "none")}
          </Badge>
        ) : null}
      </div>

      {result?.degraded ? (
        <div className="flex items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-sm">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-600" aria-hidden />
          <div>
            <p className="font-medium">检索结果已降级</p>
            <p className="text-xs text-muted-foreground">
              {labelOf(DEGRADED_REASON_LABELS, result.degraded_reason) ||
                "部分数据源不可用，结果可能不完整。"}
            </p>
          </div>
        </div>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">查询条件</CardTitle>
          <CardDescription>
            不填任何条件时展示最近更新的漏洞；版本用于判断漏洞是否命中当前版本。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form className="space-y-4" onSubmit={handleSubmit}>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div className="space-y-2">
                <Label htmlFor="software-name">软件名</Label>
                <Input
                  id="software-name"
                  value={form.softwareName}
                  onChange={(event) => setForm({ ...form, softwareName: event.target.value })}
                  placeholder="例如 nginx"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="version">版本</Label>
                <Input
                  id="version"
                  value={form.version}
                  onChange={(event) => setForm({ ...form, version: event.target.value })}
                  placeholder="例如 1.24.0"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="keyword">关键词</Label>
                <Input
                  id="keyword"
                  value={form.keyword}
                  onChange={(event) => setForm({ ...form, keyword: event.target.value })}
                  placeholder="例如 越界读取"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="vuln-id">漏洞 ID</Label>
                <Input
                  id="vuln-id"
                  value={form.id}
                  onChange={(event) => setForm({ ...form, id: event.target.value })}
                  placeholder="例如 CVE-2024-0001"
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="source">来源</Label>
                <Select
                  items={SOURCE_ITEMS}
                  value={form.source}
                  onValueChange={(value) =>
                    setForm({ ...form, source: (value as string) ?? "all" })
                  }
                >
                  <SelectTrigger id="source" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(SOURCE_ITEMS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p className="text-xs text-muted-foreground">
                  部分来源（如 NVD）的历史记录已合并为重复条目，默认不展示，勾选「已撤回漏洞」可见。
                </p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="sort">排序</Label>
                <Select
                  items={SORT_ITEMS}
                  value={form.sort}
                  onValueChange={(value) =>
                    setForm({ ...form, sort: (value as string) ?? "published_desc" })
                  }
                >
                  <SelectTrigger id="sort" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(SORT_ITEMS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="page-size">每页条数</Label>
                <Select
                  items={PAGE_SIZE_ITEMS}
                  value={form.pageSize}
                  onValueChange={(value) =>
                    setForm({ ...form, pageSize: (value as string) ?? "20" })
                  }
                >
                  <SelectTrigger id="page-size" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {Object.entries(PAGE_SIZE_ITEMS).map(([value, label]) => (
                      <SelectItem key={value} value={value}>
                        {label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label htmlFor="include-withdrawn">已撤回漏洞</Label>
                <div className="flex h-8 items-center">
                  <Button
                    type="button"
                    id="include-withdrawn"
                    variant={form.includeWithdrawn ? "secondary" : "outline"}
                    size="sm"
                    onClick={() => setForm({ ...form, includeWithdrawn: !form.includeWithdrawn })}
                  >
                    {form.includeWithdrawn ? "包含已撤回" : "仅有效漏洞"}
                  </Button>
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="enable-rerank">结果重排</Label>
                <div className="flex h-8 items-center">
                  <Button
                    type="button"
                    id="enable-rerank"
                    variant={form.enableRerank ? "secondary" : "outline"}
                    size="sm"
                    onClick={() => setForm({ ...form, enableRerank: !form.enableRerank })}
                    title="用重排模型对当前结果重新排序；未配置重排服务时后端保留原排序并标记降级原因"
                  >
                    {form.enableRerank ? "已开启" : "未开启"}
                  </Button>
                </div>
              </div>
              <div className="space-y-2">
                <Label htmlFor="enable-semantic">语义检索</Label>
                <div className="flex h-8 items-center">
                  <Button
                    type="button"
                    id="enable-semantic"
                    variant={form.enableSemantic ? "secondary" : "outline"}
                    size="sm"
                    onClick={() => setForm({ ...form, enableSemantic: !form.enableSemantic })}
                    title="语义检索用向量召回补充纯工程结果；未配置向量服务时后端会自动降级并标记原因"
                  >
                    {form.enableSemantic ? "已开启" : "未开启"}
                  </Button>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={loading}>
                {loading ? (
                  <Loader2 className="size-4 animate-spin" aria-hidden />
                ) : (
                  <SearchIcon className="size-4" aria-hidden />
                )}
                检索
              </Button>
              <Button type="button" variant="ghost" onClick={handleReset} disabled={loading}>
                <RotateCcw className="size-4" aria-hidden />
                重置
              </Button>
              <Tooltip>
                <TooltipTrigger
                  render={
                    <span className="cursor-not-allowed text-xs text-muted-foreground" tabIndex={0}>
                      语义检索 / 重排序
                    </span>
                  }
                />
                <TooltipContent>
                  检索增强能力（M2）尚未启用，当前检索仅基于结构化字段与关键词。
                </TooltipContent>
              </Tooltip>
            </div>
          </form>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">检索结果</CardTitle>
          <CardDescription>
            {loading ? "检索中…" : `共 ${total} 条结果`}
          </CardDescription>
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
                    <TableHead className="w-32">编号</TableHead>
                    <TableHead>标题</TableHead>
                    <TableHead className="w-20">等级</TableHead>
                    <TableHead className="w-24">状态</TableHead>
                    <TableHead className="w-28">版本匹配</TableHead>
                    <TableHead className="w-20">CVSS</TableHead>
                    <TableHead className="w-40">发布时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {result.items.map((item) => (
                    <TableRow
                      key={item.primary_id}
                      className="cursor-pointer"
                      onClick={() => setDetail(item)}
                    >
                      <TableCell className="font-mono text-xs">{item.primary_id}</TableCell>
                      <TableCell className="max-w-md truncate" title={item.title}>
                        {item.title}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="secondary"
                          className={SEVERITY_CLASSES[item.severity] ?? SEVERITY_CLASSES.unknown}
                        >
                          {labelOf(SEVERITY_LABELS, item.severity)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {labelOf(STATUS_LABELS, item.status)}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant="secondary"
                          className={
                            VERSION_MATCH_CLASSES[item.version_match] ??
                            VERSION_MATCH_CLASSES.unknown
                          }
                        >
                          {labelOf(VERSION_MATCH_LABELS, item.version_match)}
                        </Badge>
                      </TableCell>
                      <TableCell className="tabular-nums">{formatCvss(item.cvss_v3_score)}</TableCell>
                      <TableCell className="text-sm text-muted-foreground">
                        {formatDateTime(item.published_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          ) : result ? (
            <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground">
              没有符合条件的漏洞。
            </div>
          ) : (
            <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground">
              暂无数据。未填写条件时展示最近更新的漏洞。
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
                  onClick={() => handlePageChange(result.page - 1)}
                >
                  上一页
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={result.page >= totalPages || loading}
                  onClick={() => handlePageChange(result.page + 1)}
                >
                  下一页
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      <Dialog open={detail !== null} onOpenChange={(open) => !open && setDetail(null)}>
        <DialogContent className="sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle className="leading-snug break-words">{detail?.title}</DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {detail?.primary_id ? (
                detailPrimaryUrl ? (
                  <a
                    href={detailPrimaryUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="underline underline-offset-2 hover:text-foreground"
                    title="在来源站点查看详情"
                  >
                    {detail.primary_id}
                  </a>
                ) : (
                  detail.primary_id
                )
              ) : null}
            </DialogDescription>
          </DialogHeader>
          {detail ? (
            <div className="space-y-4 text-sm">
              <div className="flex flex-wrap gap-2">
                <Badge
                  variant="secondary"
                  className={SEVERITY_CLASSES[detail.severity] ?? SEVERITY_CLASSES.unknown}
                >
                  {labelOf(SEVERITY_LABELS, detail.severity)}
                </Badge>
                <Badge variant="outline">{labelOf(STATUS_LABELS, detail.status)}</Badge>
                <Badge
                  variant="secondary"
                  className={
                    VERSION_MATCH_CLASSES[detail.version_match] ?? VERSION_MATCH_CLASSES.unknown
                  }
                >
                  {labelOf(VERSION_MATCH_LABELS, detail.version_match)}
                </Badge>
                <Badge variant="outline">CVSS {formatCvss(detail.cvss_v3_score)}</Badge>
              </div>

              <dl className="grid gap-2 sm:grid-cols-2">
                <div>
                  <dt className="text-xs text-muted-foreground">软件</dt>
                  <dd>{detail.software || "-"}</dd>
                </div>
                <div>
                  <dt className="text-xs text-muted-foreground">发布时间</dt>
                  <dd>{formatDateTime(detail.published_at)}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-xs text-muted-foreground">来源</dt>
                  <dd className="flex flex-wrap gap-1">
                    {detailSources.length > 0 ? (
                      detailSources.map((item) => {
                        const url = sourceDetailUrl(item.source, item.source_id);
                        return (
                          <Badge key={`${item.source}:${item.source_id}`} variant="outline" className="font-mono text-xs">
                            {url ? (
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                title={`在${sourceLabel(item.source)}查看 ${item.source_id}`}
                                className="underline underline-offset-2 hover:text-foreground"
                              >
                                {sourceLabel(item.source)} · {item.source_id}
                              </a>
                            ) : (
                              `${sourceLabel(item.source)} · ${item.source_id}`
                            )}
                          </Badge>
                        );
                      })
                    ) : detail.source_ids.length > 0 ? (
                      // 兜底：后端没给来源明细时，至少把编号列出来。
                      detail.source_ids.map((sourceId) => (
                        <Badge key={sourceId} variant="outline" className="font-mono text-xs">
                          {sourceId}
                        </Badge>
                      ))
                    ) : (
                      "-"
                    )}
                  </dd>
                </div>
              </dl>

              {detailRefUrls.length > 0 ? (
                <div>
                  <h3 className="mb-1 text-xs text-muted-foreground">参考链接</h3>
                  <ul className="space-y-1">
                    {detailRefUrls.map((url) => (
                      <li key={url} className="break-all text-xs">
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="underline underline-offset-2 hover:text-foreground"
                        >
                          {url}
                        </a>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              <div>
                <h3 className="mb-1 text-xs text-muted-foreground">描述</h3>
                <p className="leading-relaxed break-words whitespace-pre-wrap">
                  {detail.description || "暂无描述。"}
                </p>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** 漏洞检索页。 */
export default function SearchPage() {
  return (
    <Protected>
      <SearchWorkbench />
    </Protected>
  );
}
