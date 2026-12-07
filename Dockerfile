# The toolchain tinybpf builds with, and tinybpf: Go, TinyGo, and the LLVM TinyGo bundles, with bpftool. The
# .devcontainer builds it; to build a program with it, from a clone of this repository:
#
#   docker build -t tinybpf .
#   docker run --rm -v "$PWD:/work" tinybpf tinybpf build ./bpf
#
# Loading a program needs a Linux kernel, a privileged container (docker run --privileged), and tracefs, which the
# container mounts with mount -t tracefs tracefs /sys/kernel/tracing.
FROM docker.io/library/golang:1.26-bookworm

ARG TINYGO_VERSION=0.45.0
ARG LLVM_VERSION=22

RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends ca-certificates gnupg lsb-release make wget pahole bpftool \
 && wget -qO /tmp/tinygo.deb \
      "https://github.com/tinygo-org/tinygo/releases/download/v${TINYGO_VERSION}/tinygo_${TINYGO_VERSION}_$(dpkg --print-architecture).deb" \
 && dpkg -i /tmp/tinygo.deb \
 && rm /tmp/tinygo.deb \
 && wget -qO /etc/apt/trusted.gpg.d/apt.llvm.org.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
 && echo "deb http://apt.llvm.org/$(lsb_release -cs)/ llvm-toolchain-$(lsb_release -cs)-${LLVM_VERSION} main" \
      > /etc/apt/sources.list.d/llvm.list \
 && apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends "llvm-${LLVM_VERSION}" \
 && rm -rf /var/lib/apt/lists/*

ENV PATH=/usr/lib/llvm-${LLVM_VERSION}/bin:$PATH

ARG VERSION=dev
COPY . /src
RUN cd /src \
 && CGO_ENABLED=0 GOFLAGS=-buildvcs=false go build -trimpath \
      -ldflags "-s -w -X github.com/kyleseneker/tinybpf/internal/cli.Version=${VERSION}" \
      -o /usr/local/bin/tinybpf ./cmd/tinybpf \
 && rm -rf /src /root/.cache/go-build

WORKDIR /work
