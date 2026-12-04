BIN := bin/tianshu
PKG := ./cmd/tianshu

.PHONY: build test lint migrate bench

## build: 编译可执行文件到 bin/tianshu
build:
	go build -o $(BIN) $(PKG)

## test: 运行全部单元测试
test:
	go test ./...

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
	go run $(PKG) migrate

## bench: 运行检索性能基准（需要 internal/search 落地后才有意义）
bench:
	go test ./internal/search -run TestSearchP95 -bench=. -benchtime=1x
