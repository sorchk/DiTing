"use client";

// 全局 Provider：会话 + Tooltip + 全局提示。

import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";

import { AuthProvider } from "@/components/auth-provider";

/** 根 Provider。 */
export function Providers({ children }: { children: React.ReactNode }) {
  return (
    <AuthProvider>
      <TooltipProvider>
        {children}
        <Toaster position="top-center" richColors />
      </TooltipProvider>
    </AuthProvider>
  );
}
