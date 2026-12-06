"use client";

// 系统设置（仅管理员）：检索增强、代理与数据同步参数。
//
// 对应接口：
//   GET   /api/v1/settings        列出设置项（敏感项只回显是否已配置）
//   PATCH /api/v1/settings        更新设置（null 表示清除该项，回落环境变量）
//   POST  /api/v1/settings/test   连通性测试（embedding / rerank）
//
// 设置项目录由后端给出（internal/settings/catalog.go），前端只按 group 分组展示，
// 不在前端硬编码具体项，避免两边目录不一致。

import { useCallback, useEffect, useMemo, useState } from "react";
import { Loader2, Plug, Save } from "lucide-react";
import { toast } from "sonner";

import { Protected } from "@/components/protected";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { apiGet, apiPatch, apiPost, errorMessage } from "@/lib/api";
import type { SettingItem, SettingsResponse, SettingsTestResponse } from "@/lib/types";

/** 分组标题与说明。 */
const GROUP_META: Record<string, { title: string; description: string }> = {
  auth: { title: "认证", description: "单用户模式下的账号状态，只读展示。" },
  embedding: { title: "向量服务", description: "语义检索的向量模型接入参数。" },
  rerank: { title: "重排服务", description: "检索结果重排（rerank）服务接入参数。" },
  ai: { title: "AI 代理", description: "访问外部服务时使用的代理。" },
  etl: { title: "数据同步", description: "漏洞数据抓取与同步参数。" },
};

/** 分组展示顺序。 */
const GROUP_ORDER = ["auth", "embedding", "rerank", "ai", "etl"];

/** 设置项类型是布尔。 */
function isBoolItem(item: SettingItem): boolean {
  return item.type === "bool";
}

/** 设置项类型是敏感项。 */
function isSecretItem(item: SettingItem): boolean {
  return item.type === "secret";
}

/** 系统设置页主体。 */
function SettingsAdmin() {
  const [items, setItems] = useState<SettingItem[]>([]);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);

  const fetchItems = useCallback(async (): Promise<SettingItem[]> => {
    const response = await apiGet<SettingsResponse>("/settings");
    return response.items ?? [];
  }, []);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const data = await fetchItems();
      setItems(data);
      const next: Record<string, string> = {};
      for (const item of data) {
        next[item.key] = item.value ?? "";
      }
      setDrafts(next);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setLoading(false);
    }
  }, [fetchItems]);

  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const data = await fetchItems();
        if (!active) return;
        setItems(data);
        const next: Record<string, string> = {};
        for (const item of data) {
          next[item.key] = item.value ?? "";
        }
        setDrafts(next);
      } catch (error) {
        if (active) toast.error(errorMessage(error));
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, [fetchItems]);

  /** 按分组归拢设置项。 */
  const groups = useMemo(() => {
    const map = new Map<string, SettingItem[]>();
    for (const item of items) {
      const bucket = map.get(item.group) ?? [];
      bucket.push(item);
      map.set(item.group, bucket);
    }
    return Array.from(map.entries()).sort(
      (a, b) => GROUP_ORDER.indexOf(a[0]) - GROUP_ORDER.indexOf(b[0]),
    );
  }, [items]);

  /** 更新草稿。 */
  const setDraft = useCallback((key: string, value: string) => {
    setDrafts((prev) => ({ ...prev, [key]: value }));
  }, []);

  /** 保存某个分组里被改动的项。 */
  const saveGroup = useCallback(
    async (group: string) => {
      const groupItems = items.filter((item) => item.group === group);
      const values: Record<string, string | boolean | null> = {};

      for (const item of groupItems) {
        if (item.read_only) continue;
        const draft = drafts[item.key] ?? "";

        if (isBoolItem(item)) {
          const current = item.value === "true";
          if (draft !== (current ? "true" : "false")) {
            values[item.key] = draft === "true";
          }
          continue;
        }

        if (isSecretItem(item)) {
          // 敏感项：空输入表示「不改动」，保持原值。
          if (draft !== "") values[item.key] = draft;
          continue;
        }

        if (draft !== (item.value ?? "")) {
          values[item.key] = draft;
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
    [drafts, items, load],
  );

  /** 清除某一项（回到环境变量口径）。 */
  const clearItem = useCallback(
    async (item: SettingItem) => {
      setSaving(true);
      try {
        await apiPatch("/settings", { values: { [item.key]: null } });
        toast.success(`已清除「${item.label}」`);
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
          const meta = GROUP_META[group] ?? { title: group, description: "" };
          const testable = group === "embedding" || group === "rerank";

          return (
            <Card key={group}>
              <CardHeader>
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <CardTitle>{meta.title}</CardTitle>
                    <CardDescription>{meta.description}</CardDescription>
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
                          <Loader2 className="size-4 animate-spin" />
                        ) : (
                          <Plug className="size-4" />
                        )}
                        测试连通
                      </Button>
                    ) : null}
                    <Button size="sm" disabled={saving} onClick={() => void saveGroup(group)}>
                      {saving ? (
                        <Loader2 className="size-4 animate-spin" />
                      ) : (
                        <Save className="size-4" />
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

                    return (
                      <div key={item.key} className="flex flex-col gap-2">
                        <div className="flex items-center gap-2">
                          <Label htmlFor={`setting-${item.key}`}>{item.label}</Label>
                          {item.read_only ? (
                            <Badge variant="secondary">只读</Badge>
                          ) : null}
                          {isSecretItem(item) && item.configured ? (
                            <Badge className="bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                              已配置
                            </Badge>
                          ) : null}
                          {item.source === "env" ? (
                            <Badge variant="outline">来自环境变量</Badge>
                          ) : null}
                        </div>

                        {item.description ? (
                          <p className="text-muted-foreground text-sm">{item.description}</p>
                        ) : null}

                        <div className="flex items-center gap-2">
                          {isBoolItem(item) ? (
                            <Switch
                              id={`setting-${item.key}`}
                              checked={draft === "true"}
                              disabled={item.read_only || saving}
                              onCheckedChange={(checked) => setDraft(item.key, checked ? "true" : "false")}
                            />
                          ) : (
                            <Input
                              id={`setting-${item.key}`}
                              className="max-w-xl"
                              type={isSecretItem(item) ? "password" : "text"}
                              value={draft}
                              disabled={item.read_only || saving}
                              placeholder={
                                isSecretItem(item) && item.configured
                                  ? `已配置（尾号 ${item.hint ?? ""}），留空表示不改动`
                                  : "未配置"
                              }
                              onChange={(event) => setDraft(item.key, event.target.value)}
                            />
                          )}

                          {item.source === "database" && !item.read_only ? (
                            <Button
                              variant="ghost"
                              size="sm"
                              disabled={saving}
                              onClick={() => void clearItem(item)}
                            >
                              清除
                            </Button>
                          ) : null}
                        </div>

                        <p className="text-muted-foreground font-mono text-xs">{item.key}</p>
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
