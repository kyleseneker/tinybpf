#!/usr/bin/env bash
# Checks bootstrap's reports of processes whose pid, parent pid, filename, exit
# code, and lifetime are known, then its in-kernel minimum duration filter.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example bootstrap
LOG="${WORK}/bootstrap.log"

# run_bootstrap FLAGS... runs bootstrap with FLAGS and waits until it has attached.
run_bootstrap() {
  start bootstrap "${BUILD_DIR}/bootstrap" --object "${BUILD_DIR}/bootstrap.bpf.o" "$@"
  ready "${PID}" grep -q "EVENT" "${LOG}"
}

run_bootstrap
# exec keeps the child's pid, and its parent is this script.
spawn /bin/sleep 0.3
SLEPT=${SPAWNED}
spawn sh -c 'exit 3'
EXITED=${SPAWNED}
sleep 1
stop "${PID}"

grep -Eq "EXEC +sleep +${SLEPT} +$$ +/bin/sleep$" "${LOG}" || fail "no EXEC line for pid ${SLEPT}"
grep -Eq "EXIT +sleep +${SLEPT} +$$ +\[0\] \([0-9]+ms\)$" "${LOG}" || fail "no EXIT [0] line for pid ${SLEPT}"
EXIT_LINE="$(grep -E "EXIT +sleep +${SLEPT} +$$ +\[0\] \([0-9]+ms\)$" "${LOG}")"
DURATION="$(sed -E 's/.*\(([0-9]+)ms\)$/\1/' <<<"${EXIT_LINE}")"
(( DURATION >= 290 )) || fail "duration ${DURATION}ms for a 300ms sleep"
grep -Eq "EXIT +sh +${EXITED} +$$ +\[3\]" "${LOG}" || fail "no EXIT [3] line for pid ${EXITED}"
pass "${EXIT_LINE}"

# The minimum duration is a global variable set before load and checked in the kernel.
run_bootstrap -d 500
spawn /bin/sleep 0.1
SHORT=${SPAWNED}
spawn /bin/sleep 0.7
LONG=${SPAWNED}
sleep 1
stop "${PID}"

if grep -Eq " ${SHORT} " "${LOG}"; then
  fail "process ${SHORT} (100ms) reported with -d 500"
fi
grep -Eq "EXIT +sleep +${LONG} " "${LOG}" || fail "process ${LONG} (700ms) not reported with -d 500"
if grep -q "EXEC" "${LOG}"; then
  fail "EXEC events reported with -d 500"
fi
pass "duration filter: $(grep -E "EXIT +sleep +${LONG} " "${LOG}")"
