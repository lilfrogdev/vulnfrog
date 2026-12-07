SHELL := /bin/sh

BIN_DIR   ?= bin
GO        ?= go
PNPM      ?= pnpm
PKG       := github.com/lilfrogdev/vulnfrog
HUB_CMD   ?= ./cmd/hub
AGENT_CMD ?= ./cmd/agent

VERSION    ?= $(shell v=$$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//'); echo $${v:-0.5.0})
COMMIT     ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(VERSION) \
	-X $(PKG)/internal/version.Commit=$(COMMIT) \
	-X $(PKG)/internal/version.BuildDate=$(BUILD_DATE)

FIPS_LDFLAGS := $(LDFLAGS) \
	-X $(PKG)/internal/version.FIPSBuild=true

GO_BUILD := CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)"

.PHONY: all web-deps web-build build build-go build-linux build-fips build-linux-fips test test-ui demo demo-start demo-stop clean

all: build

web-deps:
	$(PNPM) --dir web install --frozen-lockfile

web-build: web-deps
	$(PNPM) --dir web build
	@touch web/dist/.gitkeep

build: web-build build-go

build-go:
	@mkdir -p $(BIN_DIR)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog-hub $(HUB_CMD)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog-agent $(AGENT_CMD)

build-linux: web-build
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-hub-linux-amd64 $(HUB_CMD)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-amd64 $(AGENT_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-hub-linux-arm64 $(HUB_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-arm64 $(AGENT_CMD)

build-fips: web-build
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-hub-fips $(HUB_CMD)
	CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-fips $(AGENT_CMD)

build-linux-fips: web-build
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-hub-linux-amd64-fips $(HUB_CMD)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-amd64-fips $(AGENT_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-hub-linux-arm64-fips $(HUB_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=v1.0.0 $(GO) build -trimpath -buildvcs=false -ldflags "$(FIPS_LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-arm64-fips $(AGENT_CMD)

test: web-build
	$(GO) vet ./...
	$(GO) test ./...
	$(PNPM) --dir web exec tsc --noEmit

test-ui: build
	$(PNPM) --dir web run test:ui

demo: build
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	./$(BIN_DIR)/vulnfrog-hub --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs

demo-start: build demo-stop
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	@nohup ./$(BIN_DIR)/vulnfrog-hub --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs </dev/null >/tmp/vulnfrog-demo.log 2>&1 & \
		echo $$! > /tmp/vulnfrog-demo.pid
	@for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
		curl -fsS http://localhost:8080/api/v1/health >/dev/null 2>&1 && break; \
		sleep 0.2; \
	done
	@curl -fsS http://localhost:8080/api/v1/health >/dev/null || (cat /tmp/vulnfrog-demo.log; exit 1)
	@cat /tmp/vulnfrog-demo.log
	@echo "PID: $$(cat /tmp/vulnfrog-demo.pid)  Logs: /tmp/vulnfrog-demo.log  Stop: make demo-stop"

demo-stop:
	@if [ -f /tmp/vulnfrog-demo.pid ]; then \
		pid=$$(cat /tmp/vulnfrog-demo.pid); \
		if kill -0 "$$pid" 2>/dev/null; then kill "$$pid"; fi; \
		rm -f /tmp/vulnfrog-demo.pid; \
	fi

clean:
	rm -rf $(BIN_DIR) web/dist
