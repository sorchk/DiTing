// Package web 托管前端静态导出产物。
//
// 设计文档 §5：谛听是单进程单端口，Go 进程同时对外提供 REST（/api/v1）、
// MCP（/mcp）与前端页面（/*）。前端由 Next.js 以 output: 'export' 产出纯静态
// 文件，构建时由 `make web-build` 拷贝到本包的 dist 目录，再用 embed.FS 打进
// 二进制——运维只需要部署一个可执行文件。
//
// 未构建前端时（dist 里没有 index.html），Handler 会返回一个提示页，
// 而不是让服务启动失败：后端可以先跑起来，前端随后再构建。
package web

import (
	"embed"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// dist 是前端产物目录；all: 前缀让下划线开头的文件也被打包进来。
//
//go:embed all:dist
var assets embed.FS

// distFS 是 dist 目录的文件系统；解析失败时为 nil（此时按未构建处理）。
var distFS fs.FS

func init() {
	sub, err := fs.Sub(assets, "dist")
	if err != nil {
		return
	}
	distFS = sub
}

// Built 报告前端产物是否已随二进制打包。
func Built() bool {
	if distFS == nil {
		return false
	}
	if _, err := fs.Stat(distFS, "index.html"); err != nil {
		return false
	}
	return true
}

// Handler 返回托管前端产物的处理器。
//
// 路由约定：前端用 output: 'export' + trailingSlash 导出，每个路由对应
// dist 下的一个目录（/login/ → dist/login/index.html），由 http.FileServer
// 自动命中目录里的 index.html；未命中的路径回落到 404.html（状态码仍是 404）。
func Handler() http.Handler {
	built := Built()
	var files http.Handler
	if built {
		files = http.FileServer(http.FS(distFS))
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)

		// REST 与 MCP 不归前端管：未命中的接口路径返回与其它接口一致的错误体，
		// 免得浏览器拿到一页 HTML 却以为接口挂了。
		if clean == "/api" || strings.HasPrefix(clean, "/api/") || clean == "/mcp" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"接口不存在"}}`)
			return
		}

		setStaticHeaders(w, clean)

		if !built {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, placeholderHTML)
			return
		}

		if _, err := fs.Stat(distFS, strings.TrimPrefix(clean, "/")); err != nil && isNotExist(err) {
			serveNotFound(w)
			return
		}

		files.ServeHTTP(w, r)
	})
}

// setStaticHeaders 设置缓存与安全响应头。
//
// 带内容哈希的构建产物（/_next/static/…）可以长缓存；HTML 入口不缓存，
// 否则前端发版后用户会长时间停留在旧页面上。
func setStaticHeaders(w http.ResponseWriter, clean string) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	if strings.HasPrefix(clean, "/_next/static/") {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
		return
	}
	h.Set("Cache-Control", "no-cache")
}

// serveNotFound 输出 404 页面（存在 404.html 时用它，否则退化成纯文本）。
func serveNotFound(w http.ResponseWriter) {
	if data, err := fs.ReadFile(distFS, "404.html"); err == nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(data)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, "404 页面不存在\n")
}

// isNotExist 判断错误是不是"文件不存在"。
func isNotExist(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "file does not exist") ||
		strings.Contains(err.Error(), "no such file"))
}

// placeholderHTML 是前端未构建时给出的提示页。
const placeholderHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>谛听 DiTing</title>
<style>
  body { font-family: system-ui, "PingFang SC", "Microsoft YaHei", sans-serif; margin: 0; padding: 48px; color: #111; }
  main { max-width: 640px; margin: 0 auto; }
  code { background: #f4f4f5; padding: 2px 6px; border-radius: 4px; }
  li { line-height: 1.9; }
</style>
</head>
<body>
<main>
  <h1>谛听 DiTing</h1>
  <p>后端服务已启动，但前端静态产物没有随二进制打包。</p>
  <p>构建前端后重新编译即可：</p>
  <ul>
    <li><code>make web-build</code>：构建 Next.js 静态产物并拷贝到 <code>internal/web/dist</code></li>
    <li><code>make build</code>：重新编译 Go 二进制</li>
  </ul>
  <p>接口层不受影响，仍可直接访问 <code>/api/v1</code> 与 <code>/mcp</code>。</p>
</main>
</body>
</html>
`
