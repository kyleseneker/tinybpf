#!/usr/bin/env bash
# Runs sched_ext and checks that the kernel reports its scheduler, minimal,
# enabled while it runs and disabled after it exits.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example sched_ext

scheduler sched_ext minimal
grep -q "quit sched_ext" "${WORK}/sched_ext.log" || fail "sched_ext did not report quitting"
pass "the scheduler minimal was enabled while sched_ext ran, and disabled after"
