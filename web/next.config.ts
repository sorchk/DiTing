import type { NextConfig } from "next";

// 开发期后端地址：Next 开发服务器跑 3000，/api 与 /mcp 代理到 Go 服务。
const apiOrigin = process.env.DITING_API_ORIGIN ?? "http://127.0.0.1:9191";

const nextConfig: NextConfig = {
  // 设计文档 §12：前端纯静态导出，由 Go 的 embed.FS 托管。
  // 注意：静态导出不支持 Cache Components 与 Partial Prefetching，两者必须关闭。
  output: "export",
  // 导出目录默认 out/，交给 Go embed。
  distDir: ".next",
  // 生成 out/search/index.html 这类目录式路径，配合 Go http.FileServer 直接命中 index.html。
  trailingSlash: true,
  // 静态导出没有图片优化服务。
  images: { unoptimized: true },
  reactStrictMode: true,
  // Tailwind CSS v4 通过 Turbopack 的 CSS loader 处理（Next 16 默认方案）。
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
      },
    },
  },
  // 代理只在开发期生效：静态导出产物里不包含任何服务端路由。
  ...(process.env.NODE_ENV === "development"
    ? {
        async rewrites() {
          return [
            { source: "/api/:path*", destination: `${apiOrigin}/api/:path*` },
            { source: "/mcp", destination: `${apiOrigin}/mcp` },
          ];
        },
      }
    : {}),
};

export default nextConfig;
