# NAT_Tester — convenience targets.
#
# Test layers:
#   make test            unit + regression (with -race, fast, no network)
#   make test-smoke      smoke tests only (very fast)
#   make test-e2e        end-to-end tests against built binary
#   make test-all        everything (unit + regression + e2e + race + cover)
#   make cover           HTML coverage report
#
# Build / run:
#   make build           build CLI to bin/natprobe
#   make run             build and run a probe with default config

GO        ?= go
BIN_DIR   ?= bin
CLI_BIN   ?= $(BIN_DIR)/natprobe
COVERFILE ?= coverage.out
PKGS      ?= ./...

.PHONY: build
build:
	@mkdir -p $(BIN_DIR)
	$(GO) build -o $(CLI_BIN) ./cmd/natprobe

.PHONY: run
run: build
	$(CLI_BIN) probe

.PHONY: vet
vet:
	$(GO) vet $(PKGS)

.PHONY: test-smoke
test-smoke:
	$(GO) test -tags=smoke -count=1 -run Smoke ./...

.PHONY: test
test:
	$(GO) test -race -count=1 $(PKGS)

.PHONY: test-e2e
test-e2e: build
	$(GO) test -tags=e2e -count=1 -timeout 90s ./test/e2e/...

.PHONY: test-all
test-all: vet
	$(GO) test -tags=e2e -race -count=1 -coverprofile=$(COVERFILE) -covermode=atomic ./...
	$(GO) tool cover -func=$(COVERFILE) | tail -n 20

.PHONY: cover
cover:
	$(GO) test -coverprofile=$(COVERFILE) ./...
	$(GO) tool cover -html=$(COVERFILE)

.PHONY: clean
clean:
	rm -rf $(BIN_DIR) $(COVERFILE)

# ---- Fuzz targets -----------------------------------------------------------
# Go's fuzz engine runs ONE fuzz function per invocation. The targets below
# accept FUZZTIME=Xs (default 10s).
FUZZTIME ?= 10s

.PHONY: fuzz-stun-parse
fuzz-stun-parse:
	$(GO) test -run=^$$ -fuzz=^FuzzParse$$ -fuzztime=$(FUZZTIME) ./pkg/stun

.PHONY: fuzz-stun-decodeaddr
fuzz-stun-decodeaddr:
	$(GO) test -run=^$$ -fuzz=^FuzzDecodeAddress$$ -fuzztime=$(FUZZTIME) ./pkg/stun

.PHONY: fuzz-ai-extract
fuzz-ai-extract:
	$(GO) test -run=^$$ -fuzz=^FuzzExtractFirstJSONObject$$ -fuzztime=$(FUZZTIME) ./pkg/ai

.PHONY: fuzz-ai-verdict
fuzz-ai-verdict:
	$(GO) test -run=^$$ -fuzz=^FuzzParseVerdictFromText$$ -fuzztime=$(FUZZTIME) ./pkg/ai

.PHONY: fuzz
fuzz: fuzz-stun-parse fuzz-stun-decodeaddr fuzz-ai-extract fuzz-ai-verdict
