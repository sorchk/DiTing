"use client";

// 系统设置：按后端返回的设置项元数据自动渲染。
//
// 对应接口：
//   GET   /api/v1/settings        列出设置项（敏感项只回显是否已配置）
//   PATCH /api/v1/settings        更新设置（null 表示清除该项，回落到默认值）
//   POST  /api/v1/settings/test   连通性测试（embedding / rerank）
//
// 设置项目录由后端给出（system_settings 通用 KV），前端不硬编码具体项：
// 按 group 分区，按 value_type 选择控件（string / number / bool / json）。

import { useCallback, useEffect, useMemo, useState } from "react";
import { Loader2, Plug, Save, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { apiGet, apiPatch, apiPost, errorMessage } from "@/lib/api";
import type { SettingsItem, SettingsListResponse, SettingsTestResponse } from "@/lib/types";

/** 分组展示名（后端给出 group key，这里只补一个人类可读标题）。 */
const GROUP_TITLES: Record<string, string> = {
  embedding: "向量服务",
  rerank: "重排服务",
  ai: "AI 代理",
  etl: "数据同步",
  general: "通用设置",
};

/** 分组展示顺序（未列出的分组排在后面）。 */
const GROUP_ORDER = ["general", "embedding", "rerank", "ai", "etl"];

/** 可做连通性测试的分组。 */
const TESTABLE_GROUPS = new Set(["embedding", "rerank"]);

/** 把设置项的当前值转成可编辑的文本。 */
function toDraftText(item: SettingsItem): string {
  const value = item.value ?? item.default_value;
  if (value === null || value === undefined) return "";
  if (item.value_type === "bool") return value === true || value === "true" ? "true" : "false";
  if (item.value_type === "json") {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return "";
    }
  }
  return String(value);
}

/** 系统设置页主体。 */
function SettingsAdmin() {
  const [items, setItems] = useState<SettingsItem[]>([]);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  /** JSON 项的解析错误。 */
  const [jsonErrors, setJsonErrors] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);

  const fetchItems = useCallback(async (): Promise<SettingsItem[]> => {
    const response = await apiGet<SettingsListResponse>("/settings");
    return response.items ?? [];
  }, []);

  /** 由设置项生成草稿。敏感项不回填原值。 */
  const buildDrafts = useCallback((data: SettingsItem[]): Record<string, string> => {
    const next: Record<string, string> = {};
    for (const item of data) {
      // 敏感项留空表示「不修改」，绝不回填原值。
      next[item.key] = item.is_secret ? "" : toDraftText(item);
    }
    return next;
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchItems();
      setItems(data);
      setDrafts(buildDrafts(data));
      setJsonErrors({});
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, [buildDrafts, fetchItems]);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const data = await fetchItems();
        if (!active) return;
        setItems(data);
        setDrafts(buildDrafts(data));
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [buildDrafts, fetchItems]);

  /** 按分组归拢设置项，组内按 sort_order 排序。 */
  const groups = useMemo(() => {
    const map = new Map<string, SettingsItem[]>();
    for (const item of items) {
      const bucket = map.get(item.group) ?? [];
      bucket.push(item);
      map.set(item.group, bucket);
    }
    return Array.from(map.entries())
      .map(([group, groupItems]) => [
        group,
        [...groupItems].sort((a, b) => a.sort_order - b.sort_order),
      ] as const)
      .sort((a, b) => {
        const ai = GROUP_ORDER.indexOf(a[0]);
        const bi = GROUP_ORDER.indexOf(b[0]);
        return (ai === -1 ? GROUP_ORDER.length : ai) - (bi === -1 ? GROUP_ORDER.length : bi);
      });
  }, [items]);

  /** 更新草稿；JSON 项顺带做一次解析校验。 */
  const setDraft = useCallback((key: string, value: string) => {
    setDrafts((prev) => ({ ...prev, [key]: value }));
    setJsonErrors((prev) => {
      if (!(key in prev)) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  }, []);

  /** 校验 JSON 草稿。 */
  const validateJSON = useCallback((key: string, text: string): boolean => {
    if (!text.trim()) return true;
    try {
      JSON.parse(text);
      return true;
    } catch {
      setJsonErrors((prev) => ({ ...prev, [key]: "JSON 格式不正确" }));
      return false;
    }
  }, []);

  /** 把草稿转换成提交用的值。 */
  const toSubmitValue = useCallback((item: SettingsItem, draft: string): unknown => {
    if (item.value_type === "bool") return draft === "true";
    if (item.value_type === "number") {
      const num = Number(draft);
      return Number.isNaN(num) ? draft : num;
    }
    if (item.value_type === "json") {
      if (!draft.trim()) return null;
      return JSON.parse(draft);
    }
    return draft;
  }, []);

  /** 保存某个分组里被改动的项。 */
  const saveGroup = useCallback(
    async (group: string) => {
      const groupItems = items.filter((item) => item.group === group);
      const values: Record<string, unknown> = {};

      for (const item of groupItems) {
        if (item.is_readonly) continue;
        const draft = drafts[item.key] ?? "";

        if (item.value_type === "json" && !validateJSON(item.key, draft)) {
          toast.error(`「${item.name}」的 JSON 格式不正确`);
          return;
        }

        if (item.is_secret) {
          // 敏感项：空输入表示「不改动」，保持原值。
          if (draft !== "") values[item.key] = draft;
          continue;
        }

        if (item.value_type === "bool") {
          const current = toDraftText(item);
          if (draft !== current) values[item.key] = draft === "true";
          continue;
        }

        if (draft !== toDraftText(item)) {
          values[item.key] = toSubmitValue(item, draft);
        }
      }

      if (Object.keys(values).length === 0) {
        toast.info("没有需要保存的改动");
        return;
      }

      setSaving(true);
      try {
        await apiPatch("/settings", { values });
        toast.success("设置已保存");
        await load();
      } catch (error) {
        toast.error(errorMessage(error));
      } finally {
        setSaving(false);
      }
    },
    [drafts, items, load, toSubmitValue, validateJSON],
  );

  /** 清除某一项（回落到默认值）。 */
  const clearItem = useCallback(
    async (item: SettingsItem) => {
      setSaving(true);
      try {
        await apiPatch("/settings", { values: { [item.key]: null } });
        toast.success(`已清除「${item.name}」`);
        await load();
      } catch (error) {
        toast.error(errorMessage(error));
      } finally {
        setSaving(false);
      }
    },
    [load],
  );

  /** 连通性测试。 */
  const runTest = useCallback(async (target: string) => {
    setTesting(target);
    try {
      const response = await apiPost<SettingsTestResponse>("/settings/test", { target });
      if (response.ok) {
        toast.success(`${response.detail ?? "连通正常"}（${response.latency_ms} ms）`);
      } else {
        toast.error(response.message || "连通失败");
      }
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setTesting(null);
    }
  }, []);

  return (
    <div className="flex flex-col gap-6">
      {loading ? (
        <div className="flex flex-col gap-3">
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-32 w-full" />
          <Skeleton className="h-32 w-full" />
        </div>
      ) : (
        groups.map(([group, groupItems]) => {
          const title = GROUP_TITLES[group] ?? group;
          const testable = TESTABLE_GROUPS.has(group);

          return (
            <Card key={group}>
              <CardHeader>
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <CardTitle>{title}</CardTitle>
                    <CardDescription>共 {groupItems.length} 项设置。</CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    {testable ? (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={testing !== null}
                        onClick={() => void runTest(group)}
                      >
                        {testing === group ? (
                          <Loader2 className="size-4 animate-spin" aria-hidden />
                        ) : (
                          <Plug className="size-4" aria-hidden />
                        )}
                        测试连通
                      </Button>
                    ) : null}
                    <Button size="sm" disabled={saving} onClick={() => void saveGroup(group)}>
                      {saving ? (
                        <Loader2 className="size-4 animate-spin" aria-hidden />
                      ) : (
                        <Save className="size-4" aria-hidden />
                      )}
                      保存
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent>
                <div className="flex flex-col gap-5">
                  {groupItems.map((item) => {
                    const draft = drafts[item.key] ?? "";
                    const jsonError = jsonErrors[item.key];

                    return (
                      <div key={item.key} className="flex flex-col gap-2">
                        <div className="flex items-center gap-2">
                          <Label htmlFor={`setting-${item.key}`}>{item.name}</Label>
                          {item.is_readonly ? <Badge variant="secondary">只读</Badge> : null}
                          {item.is_secret && item.configured ? (
                            <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                              已配置
                            </Badge>
                          ) : null}
                        </div>

                        {item.description ? (
                          <p className="text-muted-foreground text-sm">{item.description}</p>
                        ) : null}

                        {item.value_type === "bool" ? (
                          <div className="flex items-center gap-2">
                            <Switch
                              id={`setting-${item.key}`}
                              checked={draft === "true"}
                              disabled={item.is_readonly || saving}
                              onCheckedChange={(checked) => setDraft(item.key, checked ? "true" : "false")}
                            />
                            <span className="text-sm text-muted-foreground">
                              {draft === "true" ? "已开启" : "已关闭"}
                            </span>
                          </div>
                        ) : item.value_type === "json" ? (
                          <div className="space-y-1">
                            <Textarea
                              id={`setting-${item.key}`}
                              className="max-w-xl font-mono text-xs"
                              rows={6}
                              value={draft}
                              disabled={item.is_readonly || saving}
                              placeholder='{"key": "value"}'
                              onChange={(event) => {
                                const next = event.target.value;
                                setDraft(item.key, next);
                                validateJSON(item.key, next);
                              }}
                            />
                            {jsonError ? (
                              <p className="text-xs text-destructive">{jsonError}</p>
                            ) : null}
                          </div>
                        ) : (
                          <Input
                            id={`setting-${item.key}`}
                            className="max-w-xl"
                            type={item.value_type === "number" ? "number" : "text"}
                            value={draft}
                            disabled={item.is_readonly || saving}
                            placeholder={
                              item.is_secret
                                ? "留空表示不修改"
                                : item.default_value !== null &&
                                    item.default_value !== undefined &&
                                    item.default_value !== ""
                                  ? `默认值：${String(item.default_value)}`
                                  : "未配置"
                            }
                            onChange={(event) => setDraft(item.key, event.target.value)}
                          />
                        )}

                        {item.is_secret ? (
                          <p className="text-xs text-muted-foreground">
                            {item.configured
                              ? `已配置${item.hint ? `（${item.hint}）` : ""}，留空表示保持原值。`
                              : "尚未配置，填写后保存即可生效。"}
                          </p>
                        ) : null}

                        {item.is_readonly ? (
                          <p className="text-xs text-muted-foreground">
                            该项由服务端固定，前端不可修改。
                          </p>
                        ) : null}

                        <div className="flex items-center gap-3">
                          <p className="text-muted-foreground font-mono text-xs">{item.key}</p>
                          {!item.is_readonly &&
                          (item.is_secret
                            ? item.configured
                            : item.value !== null && item.value !== undefined) ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={saving}
                              onClick={() => void clearItem(item)}
                            >
                              <Trash2 className="size-4" aria-hidden />
                              清除
                            </Button>
                          ) : null}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            </Card>
          );
        })
      )}
    </div>
  );
}

/** 系统设置页。 */
export default function SettingsAdminPage() {
  return (
    <Protected>
      <SettingsAdmin />
    </Protected>
  );
}
