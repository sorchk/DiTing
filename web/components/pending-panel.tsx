"use client";

// 后端接口尚未就绪时的占位面板。
//
// 设计文档把 MCP 令牌、ETL 运维、系统设置、审计日志列在 M1 里程碑内，
// 但对应的 Go 路由尚未实现；前端先给出结构与说明，避免给出能点却必然失败的交互。

import { Construction } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

/** 占位面板属性。 */
interface PendingPanelProps {
  /** 页面标题。 */
  title: string;
  /** 页面说明。 */
  description: string;
  /** 该页面依赖的后端接口清单。 */
  endpoints: { method: string; path: string; note?: string }[];
}

/** 后端待就绪占位面板。 */
export function PendingPanel({ title, description, endpoints }: PendingPanelProps) {
  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        <p className="text-sm text-muted-foreground">{description}</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <Construction className="size-4 text-muted-foreground" aria-hidden />
            接口待实现
            <Badge variant="outline">后端未就绪</Badge>
          </CardTitle>
          <CardDescription>
            以下接口已在设计文档中定义，Go 侧路由尚未实现。接口就绪后本页面会直接接入真实数据。
          </CardDescription>
        </CardHeader>
        <CardContent>
          <ul className="divide-y rounded-md border">
            {endpoints.map((endpoint) => (
              <li
                key={`${endpoint.method} ${endpoint.path}`}
                className="flex flex-col gap-1 px-3 py-2 text-sm sm:flex-row sm:items-center sm:gap-3"
              >
                <Badge variant="secondary" className="w-fit shrink-0 font-mono text-xs">
                  {endpoint.method}
                </Badge>
                <code className="font-mono text-xs">{endpoint.path}</code>
                {endpoint.note ? (
                  <span className="text-xs text-muted-foreground sm:ml-auto">{endpoint.note}</span>
                ) : null}
              </li>
            ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}
