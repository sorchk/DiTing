"use client";

// 受保护页面外壳：未登录跳登录页，
// 「必须先改密」的用户只允许停留在个人中心。
//
// 单用户模式：系统只有一个身份，没有角色之分，因此不再有 adminOnly 判断。

import { useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";

import { useAuth } from "@/components/auth-provider";
import { Skeleton } from "@/components/ui/skeleton";

/** 受保护区域属性。 */
interface ProtectedProps {
  children: React.ReactNode;
}

/** 受保护区域。 */
export function Protected({ children }: ProtectedProps) {
  const { user, loading } = useAuth();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (loading) return;
    if (!user) {
      router.replace("/login");
      return;
    }
    if (user.must_change_password && !pathname.startsWith("/profile")) {
      router.replace("/profile");
    }
  }, [loading, user, pathname, router]);

  if (loading) {
    return (
      <div className="mx-auto w-full max-w-5xl space-y-4 p-6">
        <Skeleton className="h-8 w-40" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  if (!user) {
    return null;
  }

  return <>{children}</>;
}
