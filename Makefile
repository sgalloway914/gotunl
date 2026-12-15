# gotunl Makefile. Run `make` or `make help` for the target list.
# Colors are off when NO_COLOR is set or stdout is not a terminal.

BIN      := gotunl
PKG      := ./...
TARGET   := ./build
ARCHS    := amd64 arm64
LDFLAGS  := -s -w
PREFIX   ?= $(HOME)/.local
BINDIR   ?= $(PREFIX)/bin
GO       ?= go

ifeq ($(NO_COLOR),)
ifneq ($(shell test -t 1 && echo tty),)
C_INFO  := \033[36m
C_OK    := \033[32m
C_WARN  := \033[33m
C_ERR   := \033[31m
C_BOLD  := \033[1m
C_RESET := \033[0m
endif
endif

info = @printf '$(C_INFO)==>$(C_RESET) $(C_BOLD)%s$(C_RESET)\n' "$(1)"
ok   = @printf '$(C_OK)ok$(C_RESET)  %s\n' "$(1)"
warn = @printf '$(C_WARN)warn$(C_RESET) %s\n' "$(1)"

.DEFAULT_GOAL := help
.PHONY: help setup build current install uninstall run fmt fmt-check vet lint vuln \
        test cover check deps tidy all darwin linux windows clean

help: ## Show this help
	@printf '$(C_BOLD)gotunl$(C_RESET) make targets\n\n'
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z_-]+:.*## / {printf "  $(C_INFO)%-12s$(C_RESET) %s\n", $$1, $$2}' $(MAKEFILE_LIST)
	@printf '\nVariables: PREFIX=%s  BINDIR=%s  NO_COLOR=1 (disable color)\n' "$(PREFIX)" "$(BINDIR)"

setup: ## Check the Go toolchain and download/verify dependencies
	$(call info,Checking toolchain)
	@$(GO) version
	@need=$$(awk '/^go /{print $$2}' go.mod); \
	  have=$$($(GO) env GOVERSION | sed 's/^go//'); \
	  printf 'go.mod wants %s, toolchain is %s\n' "$$need" "$$have"
	$(call info,Downloading modules)
	@$(GO) mod download
	@$(GO) mod verify
	@command -v golangci-lint >/dev/null 2>&1 || printf '$(C_WARN)warn$(C_RESET) golangci-lint not found; `make lint` will fall back to go vet\n'
	$(call ok,Ready. Next: make check build)

build: ## Build ./gotunl for this machine
	$(call info,Building $(BIN))
	@$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o ./$(BIN) .
	$(call ok,./$(BIN))

current: build ## Alias for build

install: build ## Install to ~/.local/bin (override with PREFIX= or BINDIR=)
	$(call info,Installing to $(BINDIR))
	@mkdir -p "$(BINDIR)"
	@install -m 0755 ./$(BIN) "$(BINDIR)/$(BIN)"
	$(call ok,$(BINDIR)/$(BIN))
	@case ":$$PATH:" in *":$(BINDIR):"*) ;; *) printf '$(C_WARN)warn$(C_RESET) $(BINDIR) is not on your PATH\n';; esac

uninstall: ## Remove the installed binary
	@rm -f "$(BINDIR)/$(BIN)"
	$(call ok,removed $(BINDIR)/$(BIN))

run: build ## Build and list profiles (./gotunl -l)
	@./$(BIN) -l

fmt: ## Format the code
	@$(GO) fmt $(PKG)
	$(call ok,formatted)

fmt-check: ## Fail if any file needs gofmt
	@out=$$(gofmt -l .); \
	  if [ -n "$$out" ]; then printf '$(C_ERR)needs gofmt:$(C_RESET)\n%s\n' "$$out"; exit 1; fi
	$(call ok,gofmt clean)

vet: ## Run go vet
	@$(GO) vet $(PKG)
	$(call ok,go vet clean)

lint: vet ## Run golangci-lint if installed (go vet otherwise)
	@if command -v golangci-lint >/dev/null 2>&1; then golangci-lint run; \
	  else printf '$(C_WARN)warn$(C_RESET) golangci-lint not installed, ran go vet only\n'; fi

vuln: ## Scan dependencies and code for known vulnerabilities (govulncheck)
	$(call info,Running govulncheck)
	@$(GO) run golang.org/x/vuln/cmd/govulncheck@latest $(PKG)

test: ## Run the unit tests with the race detector
	$(call info,Testing)
	@$(GO) test -race -count=1 $(PKG)
	$(call ok,tests pass)

cover: ## Run tests and write coverage.out
	@$(GO) test -race -count=1 -coverprofile=coverage.out $(PKG)
	@$(GO) tool cover -func=coverage.out | tail -n 1

check: fmt-check vet test ## Everything CI should run: gofmt, vet, tests

deps: ## Apply patch-level dependency updates (minor/major bumps are manual)
	@$(GO) get -u=patch $(PKG)
	@$(GO) mod tidy
	$(call ok,dependencies patched. Review go.mod and run make check)

tidy: ## go mod tidy
	@$(GO) mod tidy

darwin: ## Cross-compile macOS amd64, arm64 and universal into ./build
	@for GOARCH in $(ARCHS); do \
	  printf '$(C_INFO)==>$(C_RESET) darwin %s\n' $$GOARCH; \
	  mkdir -p $(TARGET)/$(BIN)-darwin-$$GOARCH; \
	  GOOS=darwin GOARCH=$$GOARCH CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(TARGET)/$(BIN)-darwin-$$GOARCH/$(BIN) . || exit 1; \
	done
	@if command -v lipo >/dev/null 2>&1; then \
	  mkdir -p $(TARGET)/$(BIN)-darwin-universal; \
	  lipo -create -output $(TARGET)/$(BIN)-darwin-universal/$(BIN) $(TARGET)/$(BIN)-darwin-amd64/$(BIN) $(TARGET)/$(BIN)-darwin-arm64/$(BIN); \
	else printf '$(C_WARN)warn$(C_RESET) lipo not found, skipped universal binary\n'; fi
	$(call ok,darwin builds in $(TARGET))

linux: ## Cross-compile Linux amd64 and arm64 into ./build
	@for GOARCH in $(ARCHS); do \
	  printf '$(C_INFO)==>$(C_RESET) linux %s\n' $$GOARCH; \
	  mkdir -p $(TARGET)/$(BIN)-linux-$$GOARCH; \
	  GOOS=linux GOARCH=$$GOARCH CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(TARGET)/$(BIN)-linux-$$GOARCH/$(BIN) . || exit 1; \
	done
	$(call ok,linux builds in $(TARGET))

windows: ## Cross-compile Windows amd64 and arm64 into ./build
	@for GOARCH in $(ARCHS); do \
	  printf '$(C_INFO)==>$(C_RESET) windows %s\n' $$GOARCH; \
	  mkdir -p $(TARGET)/$(BIN)-windows-$$GOARCH; \
	  GOOS=windows GOARCH=$$GOARCH CGO_ENABLED=0 $(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(TARGET)/$(BIN)-windows-$$GOARCH/$(BIN).exe . || exit 1; \
	done
	$(call ok,windows builds in $(TARGET))

all: check darwin linux windows ## Run checks, then build every platform

clean: ## Remove build output, the local binary and coverage files
	@rm -rf $(TARGET)/* ./$(BIN) coverage.out
	$(call ok,cleaned)
