"use client";

// 根路径：统一跳转到漏洞检索页。

import { useEffect } from "react";
import { useRouter } from "next/navigation";

export default function HomePage() {
  const router = useRouter();

  useEffect(() => {
    router.replace("/search");
  }, [router]);

  return null;
}
