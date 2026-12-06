"use client";

// 应用外壳：顶部导航 + 用户菜单。
//
// 静态导出没有服务端渲染，所有导航都在客户端完成；
// 管理菜单只有 admin 角色可见。

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { LogOut, Search, ShieldCheck, UserRound } from "lucide-react";

import { useAuth } from "@/components/auth-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

/** 导航项定义。 */
interface NavItem {
  href: string;
  label: string;
  adminOnly?: boolean;
}

/** 顶部导航项。 */
const NAV_ITEMS: NavItem[] = [
  { href: "/search", label: "漏洞检索" },
  { href: "/profile", label: "个人中心" },
  { href: "/admin/users", label: "用户管理", adminOnly: true },
  { href: "/admin/tokens", label: "MCP 令牌", adminOnly: true },
  { href: "/admin/etl", label: "同步运维", adminOnly: true },
  { href: "/admin/settings", label: "系统设置", adminOnly: true },
  { href: "/admin/audit", label: "审计日志", adminOnly: true },
  { href: "/admin/export", label: "合规导出", adminOnly: true },
];

/** 应用外壳。 */
export function AppShell({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const pathname = usePathname();
  const router = useRouter();

  const items = NAV_ITEMS.filter((item) => !item.adminOnly || user?.role === "admin");

  async function handleLogout() {
    await logout();
    router.replace("/login");
  }

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-30 border-b bg-background/95 backdrop-blur">
        <div className="mx-auto flex h-14 w-full max-w-6xl items-center gap-4 px-4">
          <Link href="/search" className="flex items-center gap-2 font-semibold">
            <ShieldCheck className="size-5" aria-hidden />
            <span>谛听</span>
          </Link>

          <nav className="hidden flex-1 items-center gap-1 md:flex">
            {items.map((item) => {
              const active = pathname.startsWith(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  className={`rounded-md px-3 py-1.5 text-sm transition-colors ${
                    active
                      ? "bg-secondary font-medium text-secondary-foreground"
                      : "text-muted-foreground hover:bg-secondary/60 hover:text-foreground"
                  }`}
                >
                  {item.label}
                </Link>
              );
            })}
          </nav>

          <div className="ml-auto flex items-center gap-2">
            {user ? (
              <DropdownMenu>
                <DropdownMenuTrigger
                  render={
                    <Button variant="ghost" size="sm" className="gap-2">
                      <UserRound className="size-4" aria-hidden />
                      <span className="hidden sm:inline">{user.username}</span>
                    </Button>
                  }
                />
                <DropdownMenuContent align="end" className="w-56">
                  {/* 标签用的是 Menu.GroupLabel，必须挂在 Menu.Group 里，
                      否则 Base UI 会抛 "MenuGroupContext is missing"，整页崩掉。 */}
                  <DropdownMenuGroup>
                    <DropdownMenuLabel>
                      <div className="flex flex-col gap-1">
                        <span>{user.display_name || user.username}</span>
                        <span className="text-xs font-normal text-muted-foreground">
                          {user.username}
                        </span>
                        <Badge variant="outline" className="w-fit">
                          {user.role === "admin" ? "管理员" : "普通用户"}
                        </Badge>
                      </div>
                    </DropdownMenuLabel>
                  </DropdownMenuGroup>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    render={
                      <Link href="/search">
                        <Search className="size-4" aria-hidden />
                        漏洞检索
                      </Link>
                    }
                  />
                  <DropdownMenuItem
                    render={
                      <Link href="/profile">
                        <UserRound className="size-4" aria-hidden />
                        个人中心
                      </Link>
                    }
                  />
                  <DropdownMenuSeparator />
                  <DropdownMenuItem
                    onClick={() => {
                      void handleLogout();
                    }}
                  >
                    <LogOut className="size-4" aria-hidden />
                    退出登录
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            ) : (
              <Button size="sm" render={<Link href="/login" />}>
                登录
              </Button>
            )}
          </div>
        </div>

        <nav className="flex items-center gap-1 overflow-x-auto border-t px-4 py-1 md:hidden">
          {items.map((item) => (
            <Link
              key={item.href}
              href={item.href}
              className="whitespace-nowrap rounded-md px-2 py-1 text-xs text-muted-foreground hover:bg-secondary/60"
            >
              {item.label}
            </Link>
          ))}
        </nav>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6">{children}</main>

      <footer className="border-t py-4 text-center text-xs text-muted-foreground">
        谛听 DiTing · 漏洞情报检索与管理系统
      </footer>
    </div>
  );
}
