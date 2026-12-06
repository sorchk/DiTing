"use client";

// 旧路径兼容页：原「MCP 令牌」页已并入「MCP 服务」页（/admin/mcp），
// 这里只做一次客户端跳转，把老书签和老链接带过去。
//
// 为什么用客户端跳转而不是 next.config 的 redirects：
// 站点是静态导出（output: 'export'），构建期不生成跳转规则，
// 只能靠前端路由在运行时处理。

import { useEffect } from "react";
import { useRouter } from "next/navigation";
import { Loader2 } from "lucide-react";

import { Skeleton } from "@/components/ui/skeleton";

/** 跳转到 MCP 服务页。 */
export default function McpTokensRedirectPage() {
  const router = useRouter();

  useEffect(() => {
    router.replace("/admin/mcp");
  }, [router]);

  return (
    <div className="mx-auto w-full max-w-5xl space-y-4 p-6">
      <p className="text-muted-foreground flex items-center gap-2 text-sm">
        <Loader2 className="size-4 animate-spin" />
        正在跳转到 MCP 服务页…
      </p>
      <Skeleton className="h-64 w-full" />
    </div>
  );
}
