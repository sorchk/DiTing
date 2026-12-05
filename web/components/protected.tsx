"use client";

// 受保护页面外壳：未登录跳登录页，非管理员跳检索页，
// 「必须先改密」的用户只允许停留在个人中心。

import { useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";

import { useAuth } from "@/components/auth-provider";
import { Skeleton } from "@/components/ui/skeleton";

/** 受保护区域属性。 */
interface ProtectedProps {
  children: React.ReactNode;
  /** 是否只允许 admin 角色访问。 */
  adminOnly?: boolean;
}

/** 受保护区域。 */
export function Protected({ children, adminOnly = false }: ProtectedProps) {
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
      return;
    }
    if (adminOnly && user.role !== "admin") {
      router.replace("/search");
    }
  }, [loading, user, adminOnly, pathname, router]);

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
