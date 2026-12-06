BIN := bin/diting
PKG := ./cmd/diting

.PHONY: build test lint migrate bench web-install web-build web-dev web-check

## build: 编译可执行文件到 bin/diting
build:
	go build -o $(BIN) $(PKG)

## test: 运行全部单元测试
# 存在 .env 时加载它（set -a 把变量导出给子进程；[ ! -f .env ] || . ./.env 在
# .env 不存在时返回 0，不会在 set -e 场景下中断）。
# 超时放宽到 30m：绝大多数用例要在独立 schema 里跑真实迁移，
# 整包（尤其 internal/api）在慢机器上会顶到 go test 默认的 10m 上限。
test:
	@set -a; [ ! -f .env ] || . ./.env; set +a; go test -timeout 30m ./...

## lint: 格式检查（gofmt）与静态检查（go vet）
# .toolchain 内是内置的 Go 工具链源码，不属于本项目，不参与格式检查。
lint:
	@files=$$(find . -name '*.go' -not -path './.toolchain/*' -not -path './.git/*' -exec gofmt -l {} +); \
	if [ -n "$$files" ]; then \
		echo "以下文件未通过 gofmt 格式化："; \
		echo "$$files"; \
		exit 1; \
	fi
	go vet ./...

## migrate: 执行数据库迁移
migrate:
	@set -a; [ ! -f .env ] || . ./.env; set +a; go run $(PKG) migrate

## bench: 运行检索性能基准（需要 internal/search 落地后才有意义）
bench:
	go test ./internal/search -run TestSearchP95 -bench=. -benchtime=1x

## web-install: 安装前端依赖
web-install:
	cd web && pnpm install

## web-build: 构建前端静态产物并拷贝到 internal/web/dist（供 embed.FS 打包）
web-build:
	cd web && pnpm build
	@find internal/web/dist -mindepth 1 ! -name '.gitkeep' -delete
	cp -r web/out/. internal/web/dist/

## web-dev: 启动前端开发服务器（3000），/api 与 /mcp 反向代理到后端 9191
web-dev:
	cd web && pnpm dev

## web-check: 前端静态检查（Radix 依赖检查 + ESLint + 类型检查）
web-check:
	cd web && pnpm check
