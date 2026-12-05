"use client";

// 系统设置（仅管理员）：后端路由尚未实现。

import { PendingPanel } from "@/components/pending-panel";
import { Protected } from "@/components/protected";

/** 系统设置页。 */
export default function SettingsAdminPage() {
  return (
    <Protected adminOnly>
      <PendingPanel
        title="系统设置"
        description="配置检索增强、限流阈值、保留策略等全局参数。"
        endpoints={[
          { method: "GET", path: "/settings", note: "读取当前设置" },
          { method: "PATCH", path: "/settings", note: "更新设置" },
        ]}
      />
    </Protected>
  );
}
