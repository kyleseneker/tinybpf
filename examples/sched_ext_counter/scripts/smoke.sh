#!/usr/bin/env bash
# Runs sched_ext_counter and checks that the kernel reports its scheduler,
# counting, enabled while it runs and disabled after, and that its running
# operation counted tasks and read a pid.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example sched_ext_counter
COUNTED='^tasks started running: [1-9][0-9]* \(last pid [1-9][0-9]*\)$'

scheduler sched_ext_counter counting 2.5
grep -Eq "${COUNTED}" "${WORK}/sched_ext_counter.log" || fail "no count of running tasks with a pid"
pass "the scheduler counting was enabled while it ran, and disabled after; $(grep -E "${COUNTED}" "${WORK}/sched_ext_counter.log" | tail -1)"
