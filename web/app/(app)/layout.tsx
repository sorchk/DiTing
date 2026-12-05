"use client";

// 已登录区域的布局：顶栏 + 内容区。

import { AppShell } from "@/components/app-shell";

export default function AppLayout({ children }: { children: React.ReactNode }) {
  return <AppShell>{children}</AppShell>;
}
