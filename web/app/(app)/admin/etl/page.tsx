"use client";

// 同步运维（仅管理员）：数据源与回填任务，后端路由尚未实现。

import { PendingPanel } from "@/components/pending-panel";
import { Protected } from "@/components/protected";

/** 同步运维页。 */
export default function EtlAdminPage() {
  return (
    <Protected adminOnly>
      <PendingPanel
        title="同步运维"
        description="管理漏洞数据源、查看回填进度与手工触发同步任务。"
        endpoints={[
          { method: "GET", path: "/etl/sources", note: "列出数据源" },
          { method: "POST", path: "/etl/sources", note: "新增数据源" },
          { method: "PATCH", path: "/etl/sources/:id", note: "启停与调整频率" },
          { method: "POST", path: "/etl/backfill", note: "触发回填任务" },
          { method: "GET", path: "/etl/backfill", note: "查询回填进度" },
        ]}
      />
    </Protected>
  );
}
