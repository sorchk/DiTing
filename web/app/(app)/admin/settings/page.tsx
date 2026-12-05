"use client";

// 系统设置页：按后端返回的元数据自动渲染。
//
// system_settings 是通用 KV 表，每一项自带名称、说明、类型、分组、
// 敏感与只读标记，因此这里不硬编码字段，而是按 value_type 选控件。
// 写入接口（PUT /settings）本轮尚未实现，保存按钮保持禁用。

import { useEffect, useMemo, useState } from "react";
import { Loader2, Save, Settings2 } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { apiGet, errorMessage } from "@/lib/api";
import type { SettingsItem, SettingsListResponse } from "@/lib/types";

/** 分组的中文名与说明。 */
const GROUP_LABELS: Record<string, { label: string; description: string }> = {
  auth: { label: "认证", description: "系统唯一用户的账号状态与凭据。" },
  embedding: { label: "向量模型", description: "漏洞描述向量化所用的嵌入模型服务。" },
  rerank: { label: "重排模型", description: "检索结果重排所用的模型服务。" },
  ai: { label: "AI 代理", description: "大模型调用所经过的代理地址。" },
  etl: { label: "数据同步", description: "漏洞情报同步任务的行为参数。" },
};

/** 设置页主体。 */
function SettingsContent() {
  const [items, setItems] = useState<SettingsItem[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [drafts, setDrafts] = useState<Record<string, string>>({});

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const result = await apiGet<SettingsListResponse>("/settings");
        if (active) setItems(result.items ?? []);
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

  // 按分组归拢，组内按 sort_order 排序。
  const groups = useMemo(() => {
    if (!items) return [];
    const map = new Map<string, SettingsItem[]>();
    for (const item of items) {
      const bucket = map.get(item.group) ?? [];
      bucket.push(item);
      map.set(item.group, bucket);
    }
    return Array.from(map.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([group, list]) => ({
        group,
        meta: GROUP_LABELS[group] ?? { label: group, description: "" },
        list: list.sort((x, y) => x.sort_order - y.sort_order),
      }));
  }, [items]);

  function updateDraft(key: string, value: string) {
    setDrafts((prev) => ({ ...prev, [key]: value }));
  }

  if (loading) {
    return (
      <div className="flex items-center gap-2 py-12 text-sm text-muted-foreground">
        <Loader2 className="size-4 animate-spin" aria-hidden />
        正在读取系统设置…
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold tracking-tight">系统设置</h1>
          <p className="text-sm text-muted-foreground">
            全部设置项存放在同一张 KV 表里，页面按后端元数据自动渲染。
          </p>
        </div>
        <Button disabled title="保存接口（PUT /api/v1/settings）尚未实现">
          <Save className="size-4" aria-hidden />
          保存
        </Button>
      </div>

      <div className="rounded-lg border border-dashed p-3 text-xs text-muted-foreground">
        保存接口（PUT /api/v1/settings）本轮尚未实现，因此本页只读；如需修改请在服务端用
        <code className="mx-1 rounded bg-muted px-1">diting admin</code> 子命令或直接改配置后重启。
      </div>

      {groups.map(({ group, meta, list }) => (
        <Card key={group}>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <Settings2 className="size-4 text-muted-foreground" aria-hidden />
              {meta.label}
              <Badge variant="outline" className="font-mono text-xs">
                {group}
              </Badge>
            </CardTitle>
            {meta.description ? <CardDescription>{meta.description}</CardDescription> : null}
          </CardHeader>
          <CardContent className="space-y-5">
            {list.map((item) => (
              <SettingRow
                key={item.key}
                item={item}
                value={drafts[item.key] ?? defaultInputValue(item)}
                onChange={(next) => updateDraft(item.key, next)}
              />
            ))}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}

/** 单个设置项的输入框初值。 */
function defaultInputValue(item: SettingsItem): string {
  if (item.value === null || item.value === undefined) return "";
  if (typeof item.value === "boolean") return item.value ? "true" : "false";
  if (typeof item.value === "object") return JSON.stringify(item.value);
  return String(item.value);
}

/** 单个设置项的行。 */
function SettingRow({
  item,
  value,
  onChange,
}: {
  item: SettingsItem;
  value: string;
  onChange: (next: string) => void;
}) {
  const disabled = item.is_readonly;

  return (
    <div className="space-y-2 border-t pt-4 first:border-t-0 first:pt-0">
      <div className="flex flex-wrap items-center gap-2">
        <Label htmlFor={`setting-${item.key}`}>{item.name || item.key}</Label>
        <code className="rounded bg-muted px-1 font-mono text-xs text-muted-foreground">
          {item.key}
        </code>
        {item.is_secret ? <Badge variant="secondary">敏感</Badge> : null}
        {disabled ? <Badge variant="outline">只读</Badge> : null}
      </div>

      {item.description ? (
        <p className="text-xs text-muted-foreground">{item.description}</p>
      ) : null}

      {item.is_secret ? (
        <div className="flex items-center gap-3">
          <Input
            id={`setting-${item.key}`}
            type="password"
            value={value}
            disabled={disabled}
            onChange={(event) => onChange(event.target.value)}
            placeholder={item.configured ? "已配置，留空表示不修改" : "尚未配置"}
          />
          {item.configured ? (
            <span className="shrink-0 text-xs text-muted-foreground">
              已配置{item.hint ? `（${item.hint}）` : ""}
            </span>
          ) : (
            <span className="shrink-0 text-xs text-muted-foreground">尚未配置</span>
          )}
        </div>
      ) : item.value_type === "bool" ? (
        <div className="flex items-center gap-2">
          <Switch
            id={`setting-${item.key}`}
            checked={value === "true"}
            disabled={disabled}
            onCheckedChange={(checked) => onChange(checked ? "true" : "false")}
          />
          <span className="text-xs text-muted-foreground">{value === "true" ? "已启用" : "未启用"}</span>
        </div>
      ) : item.value_type === "number" ? (
        <Input
          id={`setting-${item.key}`}
          type="number"
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className="max-w-xs"
        />
      ) : item.value_type === "json" ? (
        <Input
          id={`setting-${item.key}`}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className="font-mono text-xs"
          placeholder="{}"
        />
      ) : (
        <Input
          id={`setting-${item.key}`}
          value={value}
          disabled={disabled}
          onChange={(event) => onChange(event.target.value)}
          className="max-w-xl"
        />
      )}

      {disabled ? (
        <p className="text-xs text-muted-foreground">
          该项由系统维护，请通过命令行或初始化流程修改。
        </p>
      ) : null}
    </div>
  );
}

/** 系统设置页。 */
export default function SettingsAdminPage() {
  return (
    <Protected>
      <SettingsContent />
    </Protected>
  );
}
