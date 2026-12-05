"use client";

// 合规导出（仅管理员）：按筛选条件导出 CSV / Excel，并管理字段映射模板。
//
// 对应接口：
//   POST   /api/v1/export                 导出文件（响应体就是文件本身，不是 JSON）
//   GET    /api/v1/export/templates       列出字段映射模板
//   POST   /api/v1/export/templates       新建字段映射模板
//   DELETE /api/v1/export/templates/:id   删除字段映射模板
//
// 导出的响应是二进制文件，不能走 apiRequest（它按 JSON 解析），
// 所以这里自己发 fetch 再转成 Blob 下载。

import { useCallback, useEffect, useState } from "react";
import { Download, FileSpreadsheet, Loader2, Plus, Trash2 } from "lucide-react";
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
import { buildUrl, errorMessage } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import {
  EXPORT_FIELD_CATALOG,
  type ExportTemplate,
  type ExportTemplatesResponse,
} from "@/lib/types";

/** 等级筛选项（与后端 severity 取值一致）。 */
const SEVERITY_OPTIONS = ["critical", "high", "medium", "low"];

/** 等级中文名。 */
const SEVERITY_LABELS: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
};

/** 导出主体。 */
function ExportAdmin() {
  const [templates, setTemplates] = useState<ExportTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  // 筛选条件。
  const [softwareName, setSoftwareName] = useState("");
  const [version, setVersion] = useState("");
  const [keyword, setKeyword] = useState("");
  const [severities, setSeverities] = useState<string[]>([]);
  const [publishedFrom, setPublishedFrom] = useState("");
  const [publishedTo, setPublishedTo] = useState("");
  const [includeWithdrawn, setIncludeWithdrawn] = useState(false);

  // 输出格式与模板。
  const [format, setFormat] = useState("csv");
  const [templateId, setTemplateId] = useState("");
  // 勾选的导出列（源字段路径）。
  const [selectedFields, setSelectedFields] = useState<string[]>([
    "public_id",
    "title",
    "severity",
    "cvss_v3_score",
    "published_at",
    "source_ids",
  ]);

  // 模板新建对话框。
  const [templateOpen, setTemplateOpen] = useState(false);
  const [templateName, setTemplateName] = useState("");
  const [templateFormat, setTemplateFormat] = useState("csv");
  const [templateFields, setTemplateFields] = useState<string[]>(["public_id", "title", "severity"]);

  const fetchTemplates = useCallback(async (): Promise<ExportTemplate[]> => {
    const response = await fetch(buildUrl("/export/templates"), {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "include",
    });
    if (!response.ok) {
      throw new Error(`查询导出模板失败（HTTP ${response.status}）`);
    }
    const payload = (await response.json()) as ExportTemplatesResponse;
    return payload.items ?? [];
  }, []);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const data = await fetchTemplates();
        if (active) setTemplates(data);
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [fetchTemplates]);

  /** 切换等级筛选。 */
  const toggleSeverity = useCallback((value: string) => {
    setSeverities((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value],
    );
  }, []);

  /** 切换导出列。 */
  const toggleField = useCallback((value: string) => {
    setSelectedFields((prev) =>
      prev.includes(value) ? prev.filter((item) => item !== value) : [...prev, value],
    );
  }, []);

  /** 组装字段映射：目标列名取字段中文名。 */
  const buildColumns = useCallback((fields: string[]): Record<string, string> => {
    const columns: Record<string, string> = {};
    for (const field of fields) {
      const label = EXPORT_FIELD_CATALOG.find((item) => item.value === field)?.label ?? field;
      columns[label] = field;
    }
    return columns;
  }, []);

  /** 执行导出并下载文件。 */
  const runExport = useCallback(async () => {
    if (selectedFields.length === 0 && !templateId) {
      toast.error("请至少选择一个导出列，或选择一个模板");
      return;
    }

    setSubmitting(true);
    try {
      const body: Record<string, unknown> = {
        software_name: softwareName.trim(),
        version: version.trim(),
        keyword: keyword.trim(),
        severities,
        include_withdrawn: includeWithdrawn,
        format,
      };
      if (publishedFrom.trim()) body.published_from = publishedFrom.trim();
      if (publishedTo.trim()) body.published_to = publishedTo.trim();
      if (templateId) {
        body.template_id = templateId;
      } else {
        body.columns = buildColumns(selectedFields);
      }

      const response = await fetch(buildUrl("/export"), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: format === "xlsx" ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" : "text/csv",
          "X-DiTing-Request": "1",
        },
        credentials: "include",
        body: JSON.stringify(body),
      });

      if (!response.ok) {
        let message = `导出失败（HTTP ${response.status}）`;
        try {
          const payload = (await response.json()) as { error?: { message?: string } };
          if (payload.error?.message) message = payload.error.message;
        } catch {
          // 响应体不是 JSON 时沿用默认文案。
        }
        throw new Error(message);
      }

      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `diting-export.${format === "xlsx" ? "xlsx" : "csv"}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      toast.success("导出完成，已开始下载");
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }, [buildColumns, format, includeWithdrawn, keyword, publishedFrom, publishedTo, selectedFields, severities, softwareName, templateId, version]);

  /** 新建字段映射模板。 */
  const submitTemplate = useCallback(async () => {
    const trimmed = templateName.trim();
    if (!trimmed) {
      toast.error("请填写模板名称");
      return;
    }
    if (templateFields.length === 0) {
      toast.error("请至少选择一个字段");
      return;
    }
    setSubmitting(true);
    try {
      await fetch(buildUrl("/export/templates"), {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-DiTing-Request": "1" },
        credentials: "include",
        body: JSON.stringify({
          name: trimmed,
          format: templateFormat,
          columns: buildColumns(templateFields),
        }),
      }).then(async (response) => {
        if (!response.ok) {
          const payload = (await response.json().catch(() => ({}))) as {
            error?: { message?: string };
          };
          throw new Error(payload.error?.message ?? `新建模板失败（HTTP ${response.status}）`);
        }
      });
      toast.success(`模板「${trimmed}」已创建`);
      setTemplateOpen(false);
      setTemplateName("");
      setTemplates(await fetchTemplates());
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setSubmitting(false);
    }
  }, [buildColumns, fetchTemplates, templateFields, templateFormat, templateName]);

  /** 删除模板。 */
  const removeTemplate = useCallback(
    async (template: ExportTemplate) => {
      setSubmitting(true);
      try {
        const response = await fetch(buildUrl(`/export/templates/${template.id}`), {
          method: "DELETE",
          headers: { "X-DiTing-Request": "1" },
          credentials: "include",
        });
        if (!response.ok) {
          throw new Error(`删除模板失败（HTTP ${response.status}）`);
        }
        toast.success(`模板「${template.name}」已删除`);
        if (templateId === template.id) setTemplateId("");
        setTemplates(await fetchTemplates());
      } catch (error) {
        toast.error(errorMessage(error));
      } finally {
        setSubmitting(false);
      }
    },
    [fetchTemplates, templateId],
  );

  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-4">
            <div>
              <CardTitle>合规导出</CardTitle>
              <CardDescription>
                按与检索一致的条件导出漏洞清单，单次最多 50,000 行。导出行为会记入审计日志。
              </CardDescription>
            </div>
            <Button disabled={submitting} onClick={() => void runExport()}>
              {submitting ? <Loader2 className="size-4 animate-spin" /> : <Download className="size-4" />}
              导出
            </Button>
          </div>
        </CardHeader>
        <CardContent className="flex flex-col gap-6">
          {/* 筛选条件 */}
          <div className="grid gap-4 md:grid-cols-3">
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-software">产品名</Label>
              <Input
                id="export-software"
                value={softwareName}
                placeholder="例如：nginx"
                onChange={(event) => setSoftwareName(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-version">版本</Label>
              <Input
                id="export-version"
                value={version}
                placeholder="例如：1.20.1"
                onChange={(event) => setVersion(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-keyword">关键字</Label>
              <Input
                id="export-keyword"
                value={keyword}
                placeholder="标题或描述包含"
                onChange={(event) => setKeyword(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-from">发布时间起</Label>
              <Input
                id="export-from"
                value={publishedFrom}
                placeholder="2024-01-01"
                onChange={(event) => setPublishedFrom(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-to">发布时间止</Label>
              <Input
                id="export-to"
                value={publishedTo}
                placeholder="2024-12-31"
                onChange={(event) => setPublishedTo(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label>等级</Label>
              <div className="flex flex-wrap gap-2">
                {SEVERITY_OPTIONS.map((option) => (
                  <Button
                    key={option}
                    type="button"
                    size="sm"
                    variant={severities.includes(option) ? "default" : "outline"}
                    onClick={() => toggleSeverity(option)}
                  >
                    {SEVERITY_LABELS[option]}
                  </Button>
                ))}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant={includeWithdrawn ? "default" : "outline"}
              onClick={() => setIncludeWithdrawn((prev) => !prev)}
            >
              {includeWithdrawn ? "包含已撤回记录" : "不含已撤回记录"}
            </Button>
          </div>

          {/* 输出格式与模板 */}
          <div className="grid gap-4 md:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label>输出格式</Label>
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={format === "csv" ? "default" : "outline"}
                  onClick={() => setFormat("csv")}
                >
                  CSV
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={format === "xlsx" ? "default" : "outline"}
                  onClick={() => setFormat("xlsx")}
                >
                  Excel
                </Button>
              </div>
            </div>
            <div className="flex flex-col gap-2">
              <Label htmlFor="export-template">字段映射模板</Label>
              <select
                id="export-template"
                value={templateId}
                onChange={(event) => setTemplateId(event.target.value)}
                className="border-input h-9 w-full rounded-md border bg-transparent px-3 text-sm shadow-xs"
              >
                <option value="">不使用模板（按下方勾选的列导出）</option>
                {templates.map((template) => (
                  <option key={template.id} value={template.id}>
                    {template.name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* 导出列 */}
          <div className="flex flex-col gap-2">
            <Label>导出列</Label>
            <div className="flex flex-wrap gap-2">
              {EXPORT_FIELD_CATALOG.map((field) => (
                <Button
                  key={field.value}
                  type="button"
                  size="sm"
                  variant={selectedFields.includes(field.value) ? "default" : "outline"}
                  onClick={() => toggleField(field.value)}
                >
                  {field.label}
                </Button>
              ))}
            </div>
            <p className="text-muted-foreground text-xs">
              「公开编号」是可对外使用的编号；「内部主键编号」带来源命名空间前缀，仅供内部核对。
            </p>
          </div>
        </CardContent>
      </Card>

      {/* 模板管理 */}
      <Card>
        <CardHeader>
          <div className="flex items-center justify-between gap-4">
            <div>
              <CardTitle>字段映射模板</CardTitle>
              <CardDescription>把常用列组合保存成模板，下次导出直接选用。</CardDescription>
            </div>
            <Button variant="outline" onClick={() => setTemplateOpen(true)}>
              <Plus className="size-4" />
              新建模板
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称</TableHead>
                  <TableHead>格式</TableHead>
                  <TableHead>列数</TableHead>
                  <TableHead>创建时间</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {templates.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="text-muted-foreground">
                      还没有字段映射模板。
                    </TableCell>
                  </TableRow>
                ) : (
                  templates.map((template) => (
                    <TableRow key={template.id}>
                      <TableCell className="font-medium">{template.name}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{template.format}</Badge>
                      </TableCell>
                      <TableCell>{countTemplateColumns(template)}</TableCell>
                      <TableCell>{formatDateTime(template.created_at)}</TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={submitting}
                          onClick={() => void removeTemplate(template)}
                        >
                          {submitting ? (
                            <Loader2 className="size-4 animate-spin" />
                          ) : (
                            <Trash2 className="size-4" />
                          )}
                          删除
                        </Button>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* 新建模板对话框 */}
      <Dialog open={templateOpen} onOpenChange={setTemplateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>新建字段映射模板</DialogTitle>
            <DialogDescription>选择要包含的字段，保存后可直接用于导出。</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-4">
            <div className="flex flex-col gap-2">
              <Label htmlFor="template-name">模板名称</Label>
              <Input
                id="template-name"
                value={templateName}
                placeholder="例如：月度抽检清单"
                onChange={(event) => setTemplateName(event.target.value)}
              />
            </div>
            <div className="flex flex-col gap-2">
              <Label>默认格式</Label>
              <div className="flex gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant={templateFormat === "csv" ? "default" : "outline"}
                  onClick={() => setTemplateFormat("csv")}
                >
                  CSV
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant={templateFormat === "xlsx" ? "default" : "outline"}
                  onClick={() => setTemplateFormat("xlsx")}
                >
                  Excel
                </Button>
              </div>
            </div>
            <div className="flex flex-col gap-2">
              <Label>包含字段</Label>
              <div className="flex flex-wrap gap-2">
                {EXPORT_FIELD_CATALOG.map((field) => (
                  <Button
                    key={field.value}
                    type="button"
                    size="sm"
                    variant={templateFields.includes(field.value) ? "default" : "outline"}
                    onClick={() =>
                      setTemplateFields((prev) =>
                        prev.includes(field.value)
                          ? prev.filter((item) => item !== field.value)
                          : [...prev, field.value],
                      )
                    }
                  >
                    {field.label}
                  </Button>
                ))}
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTemplateOpen(false)}>
              取消
            </Button>
            <Button disabled={submitting} onClick={() => void submitTemplate()}>
              {submitting ? <Loader2 className="size-4 animate-spin" /> : <FileSpreadsheet className="size-4" />}
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** 统计模板里的列数（兼容对象与数组两种映射形态）。 */
function countTemplateColumns(template: ExportTemplate): number {
  const mapping = template.field_mapping;
  if (Array.isArray(mapping)) return mapping.length;
  return Object.keys(mapping ?? {}).length;
}

/** 页面入口：仅管理员可见。 */
export default function ExportPage() {
  return (
    <Protected adminOnly>
      <ExportAdmin />
    </Protected>
  );
}
