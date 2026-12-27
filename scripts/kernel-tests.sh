#!/usr/bin/env bash
# Runs the programs in testdata/kernel in the running kernel, and checks what they give: internal/kerneltest, which
# builds them with this checkout's tinybpf under every optimization profile. It reports each test that failed, or that
# this kernel lacks something for.
#
# Usage: sudo ./scripts/kernel-tests.sh [--build | --run]
#
#   --build  only build the programs and their test, which needs no root
#   --run    only run what --build built, as kernel-matrix.sh does in a VM booting another kernel
set -euo pipefail

source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
cd "${REPO_ROOT}/internal/kerneltest"
TEST="${REPO_ROOT}/build/kernel-tests/kernel.test"

if [[ "${1:-}" != --run ]]; then
  TINYBPF_KERNEL=build go test -count=1 -run '^TestBuild$' .
  CGO_ENABLED=0 go test -c -o "${TEST}" .
fi
if [[ "${1:-}" != --build ]]; then
  need_bpf
  loopback
  # The programs at a cgroup's hooks run for the processes in a cgroup of the test's own.
  TINYBPF_CGROUP="$(cgroup2)/tinybpf-kernel-tests"
  cgroup "${TINYBPF_CGROUP}"
  export TINYBPF_CGROUP
  echo "kernel tests: kernel $(uname -r)"
  # -test.v names a test when it starts, and what it reports follows.
  TINYBPF_KERNEL=run run_in_cgroup "${TINYBPF_CGROUP}" "${TEST}" -test.v -test.skip '^TestBuild$' 2>&1 |
    awk '/^=== RUN/ { name = $3; next }
         /_test\.go:/ { print "kernel tests: " name }
         !/--- PASS: / { print "kernel tests: " $0 }'
fi
