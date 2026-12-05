"use client";

// 会话上下文：前端所有页面通过它读取当前登录用户。
//
// 会话由后端以 HttpOnly Cookie（diting_session）维护，前端不接触令牌本身；
// 这里只在挂载时调用 GET /auth/me 拉取一次，之后由 refresh() 主动刷新。

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

import { ApiError, apiGet, apiPost } from "@/lib/api";
import type { SessionUser } from "@/lib/types";

/** 会话上下文值。 */
interface AuthContextValue {
  /** 当前登录用户；未登录时为 null。 */
  user: SessionUser | null;
  /** 首次拉取会话是否仍在进行中。 */
  loading: boolean;
  /** 重新拉取当前用户。 */
  refresh: () => Promise<void>;
  /** 登出并清理本地状态。 */
  logout: () => Promise<void>;
  /** 登录成功后写入用户信息。 */
  setUser: (user: SessionUser | null) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

/** 读取会话上下文；必须在 AuthProvider 内部使用。 */
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth 必须在 AuthProvider 内部使用");
  }
  return ctx;
}

/** 会话 Provider。 */
export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<SessionUser | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async () => {
    try {
      const me = await apiGet<SessionUser>("/auth/me");
      setUser(me);
    } catch (error) {
      // 401 表示未登录或会话过期，属于正常状态，不当作错误处理。
      if (!(error instanceof ApiError) || !error.isUnauthorized) {
        console.error("读取当前用户失败", error);
      }
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiPost("/auth/logout");
    } catch (error) {
      console.error("登出失败", error);
    } finally {
      setUser(null);
    }
  }, []);

  // 首次挂载时拉取当前用户。
  // 这里刻意在 effect 内部启动异步任务并用 active 标记避免卸载后写状态，
  // 同时避免在 effect 体内同步调用 setState 造成级联渲染。
  useEffect(() => {
    let active = true;

    void (async () => {
      try {
        const me = await apiGet<SessionUser>("/auth/me");
        if (active) setUser(me);
      } catch (error) {
        // 401 表示未登录或会话过期，属于正常状态，不当作错误处理。
        if (!(error instanceof ApiError) || !error.isUnauthorized) {
          console.error("读取当前用户失败", error);
        }
        if (active) setUser(null);
      } finally {
        if (active) setLoading(false);
      }
    })();

    return () => {
      active = false;
    };
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({ user, loading, refresh, logout, setUser }),
    [user, loading, refresh, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
