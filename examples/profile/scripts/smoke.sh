#!/usr/bin/env bash
# Checks that profile samples a busy Go process and symbolizes its user stack
# down to the function it spins in, and that kernel stacks are symbolized.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example profile burn
LOG="${WORK}/profile.log"

# CI machines are VMs without a hardware PMU, so sample with the cpu-clock software event.
start profile "${BUILD_DIR}/profile" --object "${BUILD_DIR}/profile.bpf.o" --sw-event -f 49
ready "${PID}" grep -q "^COMM: " "${LOG}"
spawn "${BUILD_DIR}/burn" --for 3s >/dev/null
sleep 0.5
stop "${PID}"

# A sample interrupting user code has no kernel stack, so the two checks look at different samples.
awk -v pid="${SPAWNED}" '
  /^COMM: / { burn = index($0, "COMM: burn (pid=" pid ")") == 1; section = ""; next }
  /^Kernel:$/ { section = "kernel"; next }
  /^Userspace:$/ { section = "user"; next }
  burn && section == "user" && / main\.burnCPU @ 0x/ { user = 1 }
  section == "kernel" && / @ 0x/ { kernel = 1 }
  END { exit !(user && kernel) }' "${LOG}" ||
  fail "no sample of burn (pid ${SPAWNED}) with main.burnCPU in its user stack, or no symbolized kernel frame"
pass "a sample of burn (pid ${SPAWNED}) with main.burnCPU in its user stack, and a symbolized kernel stack"
