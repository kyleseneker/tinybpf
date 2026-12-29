# The toolchain tinybpf builds with, as scripts/setup.sh installs it at toolchain.env's versions, and tinybpf: Go,
# TinyGo, and the LLVM TinyGo bundles, with bpftool. The .devcontainer builds it; to build a program with it, from a
# clone of this repository:
#
#   docker build -t tinybpf .
#   docker run --rm -v "$PWD:/work" tinybpf tinybpf build ./bpf
#
# Loading a program needs a Linux kernel, a privileged container (docker run --privileged), and tracefs, which the
# container mounts with mount -t tracefs tracefs /sys/kernel/tracing.
FROM docker.io/library/debian:bookworm AS toolchain

COPY toolchain.env /tmp/setup/
COPY scripts/setup.sh /tmp/setup/scripts/
RUN /tmp/setup/scripts/setup.sh \
 && . /tmp/setup/toolchain.env && ln -s "llvm-${LLVM_VERSION}" /usr/lib/llvm \
 && rm -rf /tmp/setup /var/lib/apt/lists/*

# Where setup.sh puts Go and go install its commands, and LLVM's tools, which tinybpf finds without PATH and the docs
# run by name.
ENV PATH=/usr/local/go/bin:/root/go/bin:/usr/lib/llvm/bin:$PATH

FROM toolchain AS build
ARG VERSION=dev
COPY . /src
RUN cd /src \
 && CGO_ENABLED=0 GOFLAGS=-buildvcs=false go build -trimpath \
      -ldflags "-s -w -X github.com/kyleseneker/tinybpf/internal/cli.Version=${VERSION}" \
      -o /usr/local/bin/tinybpf ./cmd/tinybpf

FROM toolchain
COPY --from=build /usr/local/bin/tinybpf /usr/local/bin/
WORKDIR /work
