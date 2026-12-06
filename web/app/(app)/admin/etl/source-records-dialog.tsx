"use client";

// 数据源已入库明细窗口（同步运维页点「累计条数」打开）。
//
// 对应接口：
//   GET /api/v1/etl/sources/:name/records
//     ?keyword=&sort=&order=&page=&page_size=
//
// 能力：分页（每页 20 条）、按名称/编号模糊搜索、按漏洞时间排序。

import { useEffect, useState } from "react";
import { Loader2, Search } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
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
import { apiGet, errorMessage } from "@/lib/api";
import {
  SEVERITY_CLASSES,
  SEVERITY_LABELS,
  STATUS_LABELS,
  formatDateTime,
  labelOf,
} from "@/lib/format";
import type { ETLSourceRecordsResponse } from "@/lib/types";

/** 每页条数（界面约定 20 条）。 */
const PAGE_SIZE = 20;

/** 排序方式选项。 */
const SORT_ITEMS: Record<string, string> = {
  published_desc: "发布时间（降序）",
  published_asc: "发布时间（升序）",
  modified_desc: "最后修改时间（降序）",
  modified_asc: "最后修改时间（升序）",
};

/** 排序选项到接口参数的映射。 */
const SORT_PARAMS: Record<string, { sort: string; order: string }> = {
  published_desc: { sort: "published_at", order: "desc" },
  published_asc: { sort: "published_at", order: "asc" },
  modified_desc: { sort: "modified_at", order: "desc" },
  modified_asc: { sort: "modified_at", order: "asc" },
};

/** 数据源明细窗口的属性。 */
interface SourceRecordsDialogProps {
  /** 来源标识；为 null 时不打开。 */
  source: string | null;
  /** 关闭窗口。 */
  onClose: () => void;
}

/** 已入库明细窗口。 */
export function SourceRecordsDialog({ source, onClose }: SourceRecordsDialogProps) {
  // 关键字分「输入框里的草稿」与「已生效的关键字」：
  // 大来源的模糊搜索要扫全表，按回车或点搜索才发请求，避免每敲一个字就查一次。
  const [draft, setDraft] = useState("");
  const [keyword, setKeyword] = useState("");
  const [sort, setSort] = useState("published_desc");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<ETLSourceRecordsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  // 自增计数：用于在筛选条件没变时强制重新拉取。
  const [refreshKey, setRefreshKey] = useState(0);

  useEffect(() => {
    if (!source) return;
    let active = true;

    void (async () => {
      try {
        const params = SORT_PARAMS[sort] ?? SORT_PARAMS.published_desc;
        const response = await apiGet<ETLSourceRecordsResponse>(
          `/etl/sources/${source}/records`,
          {
            keyword: keyword.trim() || undefined,
            sort: params.sort,
            order: params.order,
            page,
            page_size: PAGE_SIZE,
          },
        );
        if (active) setData(response);
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [source, keyword, sort, page, refreshKey]);

  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  function applySearch() {
    setLoading(true);
    setKeyword(draft.trim());
    setPage(1);
    setRefreshKey((value) => value + 1);
  }

  function changeSort(value: string | null) {
    setLoading(true);
    setSort(value ?? "published_desc");
    setPage(1);
  }

  function changePage(next: number) {
    setLoading(true);
    setPage(next);
  }

  return (
    <Dialog open={source !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-6xl">
        <DialogHeader>
          <DialogTitle>
            {source} 已入库明细
            <span className="ml-2 text-xs font-normal text-muted-foreground">
              共 {total.toLocaleString("zh-CN")} 条
            </span>
          </DialogTitle>
          <DialogDescription>
            按名称或编号模糊搜索，按漏洞时间排序；每页 {PAGE_SIZE} 条。
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-64 flex-1 space-y-1">
            <Input
              value={draft}
              placeholder="按名称或编号搜索，如 CVE-2024-1234、nginx"
              onChange={(event) => setDraft(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter") applySearch();
              }}
            />
          </div>
          <Button type="button" variant="outline" onClick={applySearch} disabled={loading}>
            <Search className="size-4" aria-hidden />
            搜索
          </Button>
          <Select items={SORT_ITEMS} value={sort} onValueChange={changeSort}>
            <SelectTrigger className="w-52">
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

        <div className="max-h-[60vh] overflow-auto rounded-md border">
          {loading && !data ? (
            <div className="space-y-2 p-3">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : (
            <Table className="min-w-[960px]">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-44">编号</TableHead>
                  <TableHead className="w-44">源内编号</TableHead>
                  <TableHead>名称</TableHead>
                  <TableHead className="w-24">等级</TableHead>
                  <TableHead className="w-24">状态</TableHead>
                  <TableHead className="w-40">发布时间</TableHead>
                  <TableHead className="w-40">最后修改</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(data?.items ?? []).map((item) => (
                  <TableRow key={`${item.source_id}-${item.primary_id}`}>
                    <TableCell className="font-mono text-xs">{item.primary_id}</TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {item.source_id}
                    </TableCell>
                    <TableCell className="max-w-md min-w-56 truncate" title={item.title}>
                      {item.title || "-"}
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
                    <TableCell className="text-sm text-muted-foreground">
                      {formatDateTime(item.published_at)}
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {formatDateTime(item.modified_at)}
                    </TableCell>
                  </TableRow>
                ))}
                {!loading && (data?.items.length ?? 0) === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="py-6 text-center text-muted-foreground">
                      没有匹配的记录。
                    </TableCell>
                  </TableRow>
                ) : null}
              </TableBody>
            </Table>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-muted-foreground">
          <span>
            第 {page} / {totalPages} 页 · 共 {total.toLocaleString("zh-CN")} 条
          </span>
          <div className="flex items-center gap-2">
            {loading ? (
              <Loader2 className="size-4 animate-spin" aria-hidden />
            ) : null}
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading || page <= 1}
              onClick={() => changePage(Math.max(1, page - 1))}
            >
              上一页
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={loading || page >= totalPages}
              onClick={() => changePage(Math.min(totalPages, page + 1))}
            >
              下一页
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
