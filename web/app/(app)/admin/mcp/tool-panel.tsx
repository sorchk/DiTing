"use client";

// MCP 工具面板：列出本服务支持的 MCP 工具，并提供参数表单与试调功能。
//
// 对应接口：
//   GET  /api/v1/mcp/tools        列出工具（与协议 tools/list 同源）
//   POST /api/v1/mcp/tools/test   试调一次工具
//
// 参数表单不是手写的：工具的入参 schema 由后端给出，
// 这里按 schema 的 properties 动态生成（字符串 / 整数 / 布尔 / 枚举），
// 后端加参数时页面自动跟着变，不用两边各改一次。

import { useCallback, useEffect, useMemo, useState } from "react";
import { Loader2, Play, Wrench } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Switch } from "@/components/ui/switch";
import { apiGet, apiPost, errorMessage } from "@/lib/api";
import type { MCPToolDefinition, MCPToolListResponse, MCPToolTestResponse } from "@/lib/types";

/** 参数的中文标签。 */
const FIELD_LABELS: Record<string, string> = {
  software_name: "软件名称",
  version: "版本",
  keyword: "关键词",
  id: "漏洞 ID",
  source: "数据来源",
  sort: "排序方式",
  page: "页码",
  page_size: "每页条数",
  include_withdrawn: "包含已撤回漏洞",
  enable_semantic: "启用语义检索",
  enable_rerank: "启用重排",
};

/** 参数的展示顺序（schema 里的 map 序列化后按键排序，这里按语义重排）。 */
const FIELD_ORDER = [
  "software_name",
  "version",
  "keyword",
  "id",
  "source",
  "sort",
  "page",
  "page_size",
  "include_withdrawn",
  "enable_semantic",
  "enable_rerank",
];

/** 排序参数的枚举值说明。 */
const SORT_LABELS: Record<string, string> = {
  cvss: "CVSS 降序",
  published_desc: "发布时间降序",
  published_asc: "发布时间升序",
  type: "漏洞类型",
};

/** 枚举参数的通用文案（未知枚举值直接显示原值）。 */
const ENUM_LABELS: Record<string, string> = {
  ...SORT_LABELS,
  cvelistv5: "CVE 列表（cvelistv5）",
  nvd: "NVD",
  osv: "OSV",
  avd: "阿里云漏洞库（AVD）",
  cnnvd: "CNNVD",
  cnvd: "CNVD",
};

/** 表单值：字符串形态统一用 string 存，布尔用 boolean 存。 */
type FieldValue = string | boolean;

/** 单个参数的结构（从 JSON Schema 的 property 里取）。 */
interface ToolField {
  /** name 是参数名（调用时用的键名）。 */
  name: string;
  /** label 是中文标签。 */
  label: string;
  /** type 是 JSON Schema 类型。 */
  type: string;
  /** required 表示必填。 */
  required: boolean;
  /** enum 是可选值集合（存在时用下拉框）。 */
  enum?: string[];
  /** description 是参数说明（schema 里没有就是空）。 */
  description: string;
}

/** 解析工具的入参 schema，得到按展示顺序排列的参数字段。 */
function parseFields(tool: MCPToolDefinition): ToolField[] {
  const schema = tool.input_schema ?? {};
  const properties = (schema.properties ?? {}) as Record<string, unknown>;
  const required = Array.isArray(schema.required) ? (schema.required as string[]) : [];

  const names = Object.keys(properties).sort((a, b) => {
    const ia = FIELD_ORDER.indexOf(a);
    const ib = FIELD_ORDER.indexOf(b);
    if (ia === -1 && ib === -1) return a.localeCompare(b);
    if (ia === -1) return 1;
    if (ib === -1) return -1;
    return ia - ib;
  });

  return names.map((name) => {
    const prop = (properties[name] ?? {}) as Record<string, unknown>;
    const enumValues = Array.isArray(prop.enum) ? (prop.enum as string[]) : undefined;
    return {
      name,
      label: FIELD_LABELS[name] ?? name,
      type: typeof prop.type === "string" ? prop.type : "string",
      required: required.includes(name),
      enum: enumValues,
      description: typeof prop.description === "string" ? prop.description : "",
    };
  });
}

/** 参数字段的初始值：布尔给 false，其余给空串。 */
function initialValues(fields: ToolField[]): Record<string, FieldValue> {
  const values: Record<string, FieldValue> = {};
  for (const field of fields) {
    values[field.name] = field.type === "boolean" ? false : "";
  }
  return values;
}

/**
 * 把表单值拼成调用参数。
 *
 * 规则：字符串留空就省略；整数留空就省略；布尔一律带上（显式表达开关状态）。
 */
function buildArguments(fields: ToolField[], values: Record<string, FieldValue>): Record<string, unknown> {
  const args: Record<string, unknown> = {};
  for (const field of fields) {
    const value = values[field.name];
    if (field.type === "boolean") {
      args[field.name] = value === true;
      continue;
    }
    const text = typeof value === "string" ? value.trim() : "";
    if (text === "") continue;
    if (field.type === "integer" || field.type === "number") {
      const num = Number(text);
      if (!Number.isFinite(num)) continue;
      args[field.name] = num;
      continue;
    }
    args[field.name] = text;
  }
  return args;
}

/** MCP 工具面板。 */
export function McpToolPanel() {
  const [tools, setTools] = useState<MCPToolDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedName, setSelectedName] = useState<string>("");

  const selected = useMemo(
    () => tools.find((tool) => tool.name === selectedName) ?? null,
    [selectedName, tools],
  );

  // 首次加载：拉一次工具清单。
  //
  // 注意：状态更新必须发生在 await 之后（不能同步调用 load），
  // 否则会触发 react-hooks/set-state-in-effect 规则。
  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const response = await apiGet<MCPToolListResponse>("/mcp/tools");
        if (!active) return;
        const items = response.items ?? [];
        setTools(items);
        setSelectedName(items[0]?.name ?? "");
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

  return (
    <Card>
      <CardHeader>
        <CardTitle>MCP 工具</CardTitle>
        <CardDescription>
          本服务对外提供的 MCP 工具，与外部客户端通过 MCP 协议看到的完全一致。
          选择一个工具，填写参数后可直接试调，确认接入前行为是否符合预期。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {loading ? (
          <div className="flex flex-col gap-2">
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-32 w-full" />
          </div>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">当前没有可用的 MCP 工具。</p>
        ) : (
          <div className="grid gap-4 lg:grid-cols-[minmax(0,20rem)_minmax(0,1fr)]">
            {/* 工具清单 */}
            <div className="flex flex-col gap-2">
              {tools.map((tool) => {
                const active = tool.name === selectedName;
                return (
                  <button
                    key={tool.name}
                    type="button"
                    onClick={() => setSelectedName(tool.name)}
                    aria-pressed={active}
                    className={`rounded-lg border p-3 text-left transition-colors ${
                      active
                        ? "border-primary bg-accent/50"
                        : "border-border hover:bg-accent/30"
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <Wrench className="text-muted-foreground size-4" aria-hidden />
                      <span className="font-medium">{tool.title}</span>
                      {tool.read_only ? (
                        <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                          只读
                        </Badge>
                      ) : null}
                    </div>
                    <code className="text-muted-foreground mt-1 block font-mono text-xs">
                      {tool.name}
                    </code>
                    <p className="text-muted-foreground mt-1 text-xs">{tool.description}</p>
                  </button>
                );
              })}
            </div>

            {/* 试调表单 */}
            <div className="min-w-0">
              {selected ? (
                <ToolTester key={selected.name} tool={selected} />
              ) : (
                <p className="text-muted-foreground text-sm">请选择左侧的工具开始试调。</p>
              )}
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

/**
 * 单个工具的试调表单。
 *
 * 切换工具时整个组件会重新挂载（调用处用 key={tool.name}），
 * 表单值与上次结果自然清空，不需要额外的重置逻辑。
 */
function ToolTester({ tool }: { tool: MCPToolDefinition }) {
  const fields = useMemo(() => parseFields(tool), [tool]);
  const [values, setValues] = useState<Record<string, FieldValue>>(() => initialValues(fields));
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<MCPToolTestResponse | null>(null);

  const setValue = useCallback((name: string, value: FieldValue) => {
    setValues((current) => ({ ...current, [name]: value }));
  }, []);

  const run = useCallback(async () => {
    const missing = fields.find(
      (field) =>
        field.required &&
        field.type !== "boolean" &&
        String(values[field.name] ?? "").trim() === "",
    );
    if (missing) {
      toast.error(`请填写「${missing.label}」`);
      return;
    }

    const args = buildArguments(fields, values);
    setRunning(true);
    try {
      const response = await apiPost<MCPToolTestResponse>("/mcp/tools/test", {
        name: tool.name,
        arguments: args,
      });
      setResult(response);
      if (response.is_error) {
        toast.error(`${tool.title}返回了失败结果`);
      }
    } catch (error) {
      setResult(null);
      toast.error(errorMessage(error));
    } finally {
      setRunning(false);
    }
  }, [fields, tool, values]);

  const requestPreview = JSON.stringify(buildArguments(fields, values), null, 2);

  return (
    <div className="flex min-w-0 flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <p className="font-medium">{tool.title}</p>
          <code className="text-muted-foreground font-mono text-xs">{tool.name}</code>
        </div>
        <Button onClick={() => void run()} disabled={running}>
          {running ? <Loader2 className="size-4 animate-spin" /> : <Play className="size-4" />}
          运行测试
        </Button>
      </div>

      {/* 参数表单 */}
      <div className="grid gap-4 sm:grid-cols-2">
        {fields.map((field) => {
          const id = `mcp-tool-${tool.name}-${field.name}`;
          const value = values[field.name] ?? "";

          if (field.type === "boolean") {
            return (
              <div key={field.name} className="flex items-center justify-between gap-3 sm:col-span-2">
                <div>
                  <Label htmlFor={id}>{field.label}</Label>
                  {field.description ? (
                    <p className="text-muted-foreground text-xs">{field.description}</p>
                  ) : null}
                </div>
                <Switch
                  id={id}
                  checked={value === true}
                  onCheckedChange={(checked) => setValue(field.name, checked)}
                />
              </div>
            );
          }

          return (
            <div key={field.name} className="flex flex-col gap-2">
              <Label htmlFor={id}>
                {field.label}
                {field.required ? <span className="text-destructive">*</span> : null}
              </Label>
              {field.enum ? (
                <Select
                  value={typeof value === "string" && value !== "" ? value : null}
                  onValueChange={(next) => setValue(field.name, next as string)}
                >
                  <SelectTrigger id={id} className="w-full">
                    <SelectValue placeholder="请选择" />
                  </SelectTrigger>
                  <SelectContent>
                    {field.enum.map((option) => (
                      <SelectItem key={option} value={option}>
                        {ENUM_LABELS[option] ?? option}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <Input
                  id={id}
                  type={field.type === "integer" || field.type === "number" ? "number" : "text"}
                  value={typeof value === "string" ? value : ""}
                  onChange={(event) => setValue(field.name, event.target.value)}
                />
              )}
              {field.description ? (
                <p className="text-muted-foreground text-xs">{field.description}</p>
              ) : null}
            </div>
          );
        })}
      </div>

      {/* 请求参数预览 */}
      <div className="flex flex-col gap-2">
        <Label>请求参数</Label>
        <pre className="bg-muted max-h-40 overflow-auto rounded-md p-3 font-mono text-xs">
          {requestPreview}
        </pre>
      </div>

      {/* 调用结果 */}
      {result ? (
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <Label>调用结果</Label>
            {result.is_error ? (
              <Badge className="bg-red-500/15 text-red-600 dark:text-red-400">失败</Badge>
            ) : (
              <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">成功</Badge>
            )}
            <span className="text-muted-foreground text-xs">耗时 {result.duration_ms} ms</span>
          </div>
          {result.text ? (
            <pre className="bg-muted max-h-48 overflow-auto rounded-md p-3 font-mono text-xs">
              {result.text}
            </pre>
          ) : null}
          {result.structured !== undefined && result.structured !== null ? (
            <div className="flex flex-col gap-2">
              <Label>结构化结果</Label>
              <pre className="bg-muted max-h-72 overflow-auto rounded-md p-3 font-mono text-xs">
                {JSON.stringify(result.structured, null, 2)}
              </pre>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
