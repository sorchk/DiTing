"use client";

// 审计日志（仅管理员）：后端路由尚未实现。

import { PendingPanel } from "@/components/pending-panel";
import { Protected } from "@/components/protected";

/** 审计日志页。 */
export default function AuditAdminPage() {
  return (
    <Protected adminOnly>
      <PendingPanel
        title="审计日志"
        description="查询登录、改密、令牌与数据源变更等审计事件。"
        endpoints={[
          { method: "GET", path: "/audit-logs", note: "分页查询审计事件" },
        ]}
      />
    </Protected>
  );
}
