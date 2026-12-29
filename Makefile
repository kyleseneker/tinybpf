.PHONY: help build test test-examples test-kernel fixtures generate bench cover vet fmt lint check clean doctor setup vm sync e2e docs docs-serve

.DEFAULT_GOAL := build

BIN := tinybpf
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/kyleseneker/tinybpf/internal/cli.Version=$(VERSION)

# UPDATE=1 makes the tests rewrite the golden manifests in testdata and the sections in docs/support-matrix.md, which
# they otherwise check.
export UPDATE

# The toolchain's versions: TINYGO_VERSION and the others.
include toolchain.env

help:
	@echo "tinybpf Makefile targets:"
	@echo "  build              Build the tinybpf binary"
	@echo "  test               Run unit tests (UPDATE=1 rewrites testdata/kitchensink.manifest and the sections in docs/support-matrix.md)"
	@echo "  test-examples      Build every example twice per arch and check it against testdata/examples (UPDATE=1 rewrites them; needs TinyGo, LLVM)"
	@echo "  test-kernel        Run the programs in testdata/kernel in this kernel (Linux, requires root; needs TinyGo, LLVM)"
	@echo "  fixtures           Regenerate the TinyGo IR fixtures the transform tests read (needs docker or podman)"
	@echo "  generate           Regenerate the helper tables from the kernel's bpf.h and the examples' loaders (needs TinyGo, LLVM)"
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
	@echo "  e2e                Run e2e.sh and every example's smoke check (Linux, requires root)"
	@echo "  docs               Build the docs site, failing on a broken link (needs Python 3.11 or later)"
	@echo "  docs-serve         Serve the docs site locally (needs Python 3.11 or later)"
	@echo "  clean              Remove build artifacts"

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -trimpath -o $(BIN) ./cmd/tinybpf

test:
	go test ./...

test-examples:
	TINYBPF_EXAMPLES=1 GOWORK=off go test -run TestBuildExamples -v .

test-kernel:
	./scripts/kernel-tests.sh --build
	sudo ./scripts/kernel-tests.sh --run

TINYGO_FLAGS := -gc=none -scheduler=none -panic=trap -opt=0

# The IR fixtures are TinyGo's output for linux/amd64 from toolchain.env's TinyGo image, so they are the same wherever
# they are made: the image fixes TinyGo, Go, and the paths in their debug information. CI regenerates them and fails on
# a diff. CONTAINER=none makes them with the TinyGo on PATH instead, for Linux on the host's architecture, as compat
# does to test each lane's TinyGo on what it makes.
FIXTURE_IMAGE := docker.io/tinygo/tinygo:$(TINYGO_VERSION)
CONTAINER ?= $(shell command -v docker || command -v podman)
ifeq ($(CONTAINER),none)
FIXTURE = cd $(1) && GOWORK=off GOOS=linux tinygo build $(TINYGO_FLAGS) -o $(CURDIR)/$(3) $(2)
else
FIXTURE = $(CONTAINER) run --rm --platform linux/amd64 -v "$(CURDIR):/src:ro" -e GOWORK=off -e GOOS=linux -e GOARCH=amd64 \
	$(FIXTURE_IMAGE) sh -c 'cd /src/$(1) && tinygo build $(TINYGO_FLAGS) -o /tmp/out.ll $(2) && cat /tmp/out.ll' > $(3).tmp \
	&& mv $(3).tmp $(3)
endif

fixtures:
	$(call FIXTURE,.,./testdata/probe,testdata/tinygo_probe.ll)
	$(call FIXTURE,examples/bootstrap,./bpf,testdata/tinygo_core.ll)
	$(call FIXTURE,.,./testdata/kitchensink,testdata/tinygo_kitchensink.ll)

# The generated files, which CI regenerates and fails on a diff: the helper tables, from the kernel's bpf.h, and each
# example's loader, from its object.
generate:
	go generate ./internal/transform
	for dir in examples/*/; do $(MAKE) -C "$$dir" generate || exit 1; done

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
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run ./...

check: lint test

clean:
	rm -f $(BIN) coverage.out
	rm -rf build/ dist/ site/ .docs-venv/

doctor: build
	./$(BIN) doctor

setup:
	@./scripts/setup.sh

vm:
	@./scripts/create-vm.sh

sync:
	tar czf /tmp/tinybpf.tar.gz --exclude=.git --exclude=build --exclude=dist --exclude=site --exclude=.docs-venv .
	scp -P 2222 /tmp/tinybpf.tar.gz ubuntu@localhost:/tmp/
	ssh -p 2222 ubuntu@localhost 'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"; mkdir -p ~/tinybpf && cd ~/tinybpf && tar xzf /tmp/tinybpf.tar.gz'

e2e:
	sudo ./scripts/e2e.sh
	sudo ./scripts/smoke-examples.sh

MKDOCS := .docs-venv/bin/mkdocs

# MkDocs gets its own environment, since Homebrew's Python refuses pip install. Needs Python 3.11 or later.
$(MKDOCS): docs-requirements.txt
	python3 -m venv --clear .docs-venv
	.docs-venv/bin/pip install -q --disable-pip-version-check -r docs-requirements.txt
	@touch $@

docs: $(MKDOCS)
	$(MKDOCS) build --strict

docs-serve: $(MKDOCS)
	$(MKDOCS) serve
