#!/usr/bin/env bash
# Checks the README's quick start: a project that runs tinybpf as a Go tool and
# that tinybpf init writes must build, generate its loader, compile, and run,
# reporting the pid of a known exec.
#
# Usage: sudo ./scripts/scaffold-smoke.sh
#
# The project uses this checkout of tinybpf, or with TINYBPF_VERSION set, that
# published version, as a user's would.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
need_bpf

mkdir -p "${WORK}/my_probe"
cd "${WORK}/my_probe"
go mod init my_probe
if [[ -n "${TINYBPF_VERSION:-}" ]]; then
  go get -tool "github.com/kyleseneker/tinybpf/cmd/tinybpf@${TINYBPF_VERSION}"
else
  go mod edit -require=github.com/kyleseneker/tinybpf@v0.0.0 -replace="github.com/kyleseneker/tinybpf=${REPO_ROOT}" \
    -tool=github.com/kyleseneker/tinybpf/cmd/tinybpf
  go mod tidy
fi
go tool tinybpf version
go tool tinybpf init my_probe
make build
# The generate commands of docs/cli-reference.md, for an object the loader embeds and for one it takes the path of.
go tool tinybpf generate --package main build/my_probe.bpf.o
go tool tinybpf generate --package loader --output internal/loader/objects_bpf.go build/my_probe.bpf.o
make generate
go mod tidy
go build ./internal/loader
go build -o my_probe .

start my_probe ./my_probe
ready "${PID}" grep -q "tracing execs" "${WORK}/my_probe.log"
# exec keeps the child's pid. Some 7.0 kernels run sys_enter tracepoint programs only on CPU 0; see
# docs/troubleshooting.md.
spawn taskset -c 0 /bin/true
sleep 1
stop "${PID}"

grep -qx "exec by pid ${SPAWNED}" "${WORK}/my_probe.log" || fail "no event for the exec of pid ${SPAWNED}"
pass "exec by pid ${SPAWNED}"
