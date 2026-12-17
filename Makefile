SHELL := /bin/sh

BIN_DIR   ?= bin
GO        ?= go
PKG       := github.com/lilfrogdev/vulnfrog
CLI_CMD   ?= ./cmd/vulnfrog
AGENT_CMD ?= ./cmd/agent

GOFIPS140 ?= v1.0.0
FIPS_BUILD := $(if $(filter off,$(or $(strip $(GOFIPS140)),off)),false,true)

# Validate raw unexpanded SOURCE_DATE_EPOCH before any $(shell ...) call.
RAW_SOURCE_DATE_EPOCH := $(strip $(value SOURCE_DATE_EPOCH))
ifneq ($(RAW_SOURCE_DATE_EPOCH),)
EPOCH_NON_DIGITS := $(subst 0,,$(subst 1,,$(subst 2,,$(subst 3,,$(subst 4,,$(subst 5,,$(subst 6,,$(subst 7,,$(subst 8,,$(subst 9,,$(RAW_SOURCE_DATE_EPOCH)))))))))))
ifneq ($(EPOCH_NON_DIGITS),)
$(error invalid SOURCE_DATE_EPOCH)
endif
RESOLVED_SOURCE_DATE_EPOCH := $(RAW_SOURCE_DATE_EPOCH)
else
RESOLVED_SOURCE_DATE_EPOCH := $(shell git show -s --format=%ct HEAD 2>/dev/null || echo 0)
EPOCH_NON_DIGITS := $(subst 0,,$(subst 1,,$(subst 2,,$(subst 3,,$(subst 4,,$(subst 5,,$(subst 6,,$(subst 7,,$(subst 8,,$(subst 9,,$(RESOLVED_SOURCE_DATE_EPOCH)))))))))))
ifeq ($(RESOLVED_SOURCE_DATE_EPOCH),)
$(error invalid SOURCE_DATE_EPOCH)
endif
ifneq ($(EPOCH_NON_DIGITS),)
$(error invalid SOURCE_DATE_EPOCH)
endif
endif

RESOLVED_VERSION := $(or $(strip $(VERSION)),$(shell v=$$(git diff --quiet HEAD 2>/dev/null && git describe --tags --abbrev=0 --exact-match 2>/dev/null | sed 's/^v//'); echo $${v:-0.18.0}))
RESOLVED_COMMIT := $(or $(strip $(COMMIT)),$(shell git rev-parse --short=12 HEAD 2>/dev/null || echo dev))

# Normalize decimal leading zeros and select the date dialect explicitly.
NORMALIZED_EPOCH := $(shell printf '%s' '$(RESOLVED_SOURCE_DATE_EPOCH)' | sed 's/^0*\([0-9]\)/\1/')
RESOLVED_BUILD_DATE := $(if $(strip $(BUILD_DATE)),$(strip $(BUILD_DATE)),$(shell if date -u -d '@0' +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then date -u -d '@$(NORMALIZED_EPOCH)' +%Y-%m-%dT%H:%M:%SZ; elif date -u -r 0 +%Y-%m-%dT%H:%M:%SZ >/dev/null 2>&1; then date -u -r '$(NORMALIZED_EPOCH)' +%Y-%m-%dT%H:%M:%SZ; else exit 1; fi))
ifeq ($(strip $(RESOLVED_BUILD_DATE)),)
$(error failed to convert SOURCE_DATE_EPOCH=$(RESOLVED_SOURCE_DATE_EPOCH) to UTC BUILD_DATE)
endif

LDFLAGS := -s -w \
	-X $(PKG)/internal/version.Version=$(RESOLVED_VERSION) \
	-X $(PKG)/internal/version.Commit=$(RESOLVED_COMMIT) \
	-X $(PKG)/internal/version.BuildDate=$(RESOLVED_BUILD_DATE) \
	-X $(PKG)/internal/version.FIPSBuild=$(FIPS_BUILD)

GO_BUILD := CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)"

.PHONY: all build build-go build-linux build-windows test test-cli verify-reproducible demo demo-start demo-stop clean

all: build

build: build-go

build-go:
	@mkdir -p $(BIN_DIR)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog $(CLI_CMD)
	$(GO_BUILD) -o $(BIN_DIR)/vulnfrog-agent $(AGENT_CMD)

build-linux:
	@mkdir -p $(BIN_DIR)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-linux-amd64 $(CLI_CMD)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-amd64 $(AGENT_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-linux-arm64 $(CLI_CMD)
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-agent-linux-arm64 $(AGENT_CMD)
	cd $(BIN_DIR) && (sha256sum vulnfrog-linux-amd64 vulnfrog-agent-linux-amd64 vulnfrog-linux-arm64 vulnfrog-agent-linux-arm64 2>/dev/null || shasum -a 256 vulnfrog-linux-amd64 vulnfrog-agent-linux-amd64 vulnfrog-linux-arm64 vulnfrog-agent-linux-arm64) > SHA256SUMS

build-windows:
	@mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-windows-amd64.exe $(CLI_CMD)
	GOOS=windows GOARCH=arm64 CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) build -trimpath -buildvcs=false -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/vulnfrog-windows-arm64.exe $(CLI_CMD)

test:
	$(GO) vet ./...
	CGO_ENABLED=0 GOFIPS140=$(GOFIPS140) $(GO) test ./...

test-cli: build
	./scripts/smoke-cli.sh

verify-reproducible:
	./scripts/verify-reproducible.sh

demo: build
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	./$(BIN_DIR)/vulnfrog serve --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080

demo-start: build demo-stop
	@rm -rf /tmp/vulnfrog-demo.db /tmp/vulnfrog-demo.db-wal /tmp/vulnfrog-demo.db-shm /tmp/vulnfrog-demo-logs
	@nohup ./$(BIN_DIR)/vulnfrog serve --demo --db /tmp/vulnfrog-demo.db --log-dir /tmp/vulnfrog-demo-logs --listen 127.0.0.1:8080 --base-url http://127.0.0.1:8080 </dev/null >/tmp/vulnfrog-demo.log 2>&1 & \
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
	rm -rf $(BIN_DIR)
