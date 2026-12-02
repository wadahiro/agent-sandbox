BIN_DIR ?= bin
BIN     := $(BIN_DIR)/asb
PKG     := ./cmd/asb
GO      ?= go

.DEFAULT_GOAL := build

.PHONY: build install test vet fmt fmt-check check clean help

build: ## asb バイナリを bin/ にビルドする
	$(GO) build -o $(BIN) $(PKG)

install: ## asb を GOBIN にインストールする
	$(GO) install $(PKG)

test: ## 全パッケージのテストを実行する
	$(GO) test ./...

vet: ## go vet を実行する
	$(GO) vet ./...

fmt: ## gofmt でソースを整形する
	gofmt -w cmd internal

fmt-check: ## 整形漏れがあれば失敗する
	@out="$$(gofmt -l cmd internal)"; \
	if [ -n "$$out" ]; then echo "gofmt が必要:"; echo "$$out"; exit 1; fi

check: fmt-check vet test ## CI 相当の検査をまとめて実行する

clean: ## ビルド成果物を削除する
	rm -rf $(BIN_DIR)

help: ## ターゲット一覧を表示する
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'
