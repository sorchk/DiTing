"use client";

// 导入结果窗口（运维页导入官方漏洞包后弹出）。
//
// 对应接口：
//   POST /api/v1/etl/sources/:name/import
//
// 每个文件一行：成功给计数，失败给原因——
// 官方包动辄几百 MB，一次传几个文件很常见，
// 逐文件的结果比一句「导入完成」有用得多。

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import type { ETLImportResponse } from "@/lib/types";

/** 导入结果窗口的属性。 */
interface ImportResultDialogProps {
  /** 导入结果；为 null 时不打开。 */
  result: ETLImportResponse | null;
  /** 关闭窗口。 */
  onClose: () => void;
}

/** 导入结果窗口。 */
export function ImportResultDialog({ result, onClose }: ImportResultDialogProps) {
  const files = result?.files ?? [];

  return (
    <Dialog open={result !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>导入结果</DialogTitle>
          <DialogDescription>
            {result
              ? `来源 ${result.source}：解析 ${result.total.toLocaleString("zh-CN")} 条，新增 ${result.inserted.toLocaleString("zh-CN")}，更新 ${result.updated.toLocaleString("zh-CN")}，失败 ${result.failed.toLocaleString("zh-CN")}`
              : ""}
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-[50vh] overflow-auto rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>文件</TableHead>
                <TableHead className="w-24">解析</TableHead>
                <TableHead className="w-24">新增</TableHead>
                <TableHead className="w-24">更新</TableHead>
                <TableHead className="w-24">失败</TableHead>
                <TableHead>说明</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {files.map((file) => (
                <TableRow key={file.file}>
                  <TableCell className="font-mono text-xs" title={file.file}>
                    {file.file}
                  </TableCell>
                  <TableCell className="tabular-nums">{file.total}</TableCell>
                  <TableCell className="tabular-nums">{file.inserted}</TableCell>
                  <TableCell className="tabular-nums">{file.updated}</TableCell>
                  <TableCell className="tabular-nums">{file.failed}</TableCell>
                  <TableCell className="text-sm">
                    {file.error ? (
                      <Badge variant="secondary" className="bg-red-500/15 text-red-600 dark:text-red-400">
                        {file.error}
                      </Badge>
                    ) : (
                      <span className="text-muted-foreground">成功</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            关闭
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
