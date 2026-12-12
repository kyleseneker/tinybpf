.PHONY: help build test test-examples fixtures bench cover vet fmt lint check clean doctor setup vm sync e2e example

.DEFAULT_GOAL := build

BIN := tinybpf
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/kyleseneker/tinybpf/internal/cli.Version=$(VERSION)

help:
	@echo "tinybpf Makefile targets:"
	@echo "  build              Build the tinybpf binary"
	@echo "  test               Run unit tests"
	@echo "  test-examples      Build every example twice per arch and check it against testdata/examples (UPDATE=1 rewrites them; needs TinyGo, LLVM)"
	@echo "  fixtures           Regenerate the TinyGo IR fixtures the transform tests read (needs docker or podman)"
	@echo "  bench              Run transform-pass benchmarks"
	@echo "  cover              Run tests with coverage report"
	@echo "  vet                Run go vet"
	@echo "  lint               Run golangci-lint"
	@echo "  check              lint + test"
	@echo "  fmt                Format with gofmt"
	@echo "  doctor             Build and run toolchain diagnostic"
	@echo "  setup              Install dev dependencies"
	@echo "  vm                 Create and boot a QEMU VM (macOS only)"
	@echo "  sync               Sync repo into the VM"
	@echo "  e2e                Run E2E validation (Linux, requires root)"
	@echo "  example NAME=<n>   Build CLI + a specific example"
	@echo "  clean              Remove build artifacts"

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o $(BIN) ./cmd/tinybpf

test:
	go test ./...

test-examples:
	TINYBPF_EXAMPLES=1 GOWORK=off go test -run TestBuildExamples -v . $(if $(UPDATE),-update)

TINYGO_FLAGS := -gc=none -scheduler=none -panic=trap -opt=0

# The IR fixtures are TinyGo's output for linux/amd64 from a pinned image, so they are the same wherever they are
# made: the image fixes TinyGo, Go, and the paths in their debug information. CI regenerates them and fails on a diff.
# Keep the image's TinyGo the setup-toolchain default and internal/doctor's supportedTinyGo.
FIXTURE_IMAGE := docker.io/tinygo/tinygo:0.45.0
CONTAINER ?= $(shell command -v docker || command -v podman)
FIXTURE_TINYGO = $(CONTAINER) run --rm --platform linux/amd64 -v "$(CURDIR):/src:ro" -e GOWORK=off -e GOOS=linux -e GOARCH=amd64 \
	$(FIXTURE_IMAGE) sh -c 'cd /src/$(1) && tinygo build $(TINYGO_FLAGS) -o /tmp/out.ll $(2) && cat /tmp/out.ll'

fixtures:
	$(call FIXTURE_TINYGO,.,./internal/ir/testdata/probe) > internal/ir/testdata/tinygo_probe.ll.tmp
	mv internal/ir/testdata/tinygo_probe.ll.tmp internal/ir/testdata/tinygo_probe.ll
	$(call FIXTURE_TINYGO,examples/bootstrap,./bpf) > internal/ir/testdata/tinygo_core.ll.tmp
	mv internal/ir/testdata/tinygo_core.ll.tmp internal/ir/testdata/tinygo_core.ll
	$(call FIXTURE_TINYGO,.,./internal/ir/testdata/kitchensink) > internal/ir/testdata/tinygo_kitchensink.ll.tmp
	mv internal/ir/testdata/tinygo_kitchensink.ll.tmp internal/ir/testdata/tinygo_kitchensink.ll

bench:
	go test -bench=. -benchmem ./internal/transform/

cover:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

vet:
	go vet ./...

fmt:
	gofmt -w .

lint:
	golangci-lint run ./...

check: lint test

clean:
	rm -f $(BIN) coverage.out
	rm -rf build/ dist/

doctor: build
	./$(BIN) doctor

example:
ifndef NAME
	$(error NAME is required. Usage: make example NAME=minimal)
endif
	@echo "[1/3] build tinybpf"
	@CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o $(BIN) ./cmd/tinybpf
	@echo "[2/3] tinybpf build -> examples/$(NAME)/build/"
	@cd examples/$(NAME) && ../../$(BIN) build --verbose ./bpf
	@echo "[3/3] go build loader -> examples/$(NAME)/build/"
	@cd examples/$(NAME) && go build -o build/ ./cmd/...

setup:
	@./scripts/setup.sh

vm:
	@./scripts/create-vm.sh

sync:
	tar czf /tmp/tinybpf.tar.gz --exclude=.git --exclude=build --exclude=dist .
	scp -P 2222 /tmp/tinybpf.tar.gz ubuntu@localhost:/tmp/
	ssh -p 2222 ubuntu@localhost 'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"; mkdir -p ~/tinybpf && cd ~/tinybpf && tar xzf /tmp/tinybpf.tar.gz'

e2e:
	sudo ./scripts/e2e.sh
	sudo ./scripts/smoke-examples.sh
