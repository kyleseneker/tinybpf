#!/usr/bin/env bash
# Checks docs/testing.md: its program and that program's test, and its test of the tutorial's program, taken from the
# pages, must build and pass; and the first test must fail for a program that blocks nothing.
#
# Usage: sudo ./scripts/testing-smoke.sh
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
need_bpf

# passes TEST CASES runs the project's tests and checks that TEST passed, with CASES cases, rather than being skipped.
passes() {
  make generate
  go mod tidy
  go test -count=1 -v . >"${WORK}/test.log" 2>&1 || fail "$1 failed"
  grep -q "^--- PASS: $1 " "${WORK}/test.log" || fail "$1 didn't run"
  [[ "$(grep -c "^    --- PASS: $1/" "${WORK}/test.log")" == "$2" ]] || fail "$1 didn't pass $2 cases"
}

project udpfilter
rm main.go
block testing.md go 0 >bpf/udpfilter.go
block testing.md json 0 >tinybpf.json
block testing.md go 1 >udpfilter_test.go
passes TestUDPFilter 5

sed -i 's/return bpf.XDPDrop/return bpf.XDPPass/' bpf/udpfilter.go
make generate
if go test -count=1 . >"${WORK}/test.log" 2>&1; then
  fail "the test passed for a program that blocks nothing"
fi
grep -q "returned 2, want 1" "${WORK}/test.log" || fail "the test failed otherwise for a program that blocks nothing"

project execcount
block tutorial.md go 0 >bpf/execcount.go
block tutorial.md json 0 >tinybpf.json
block tutorial.md go 1 >main.go
block testing.md go 4 >execcount_test.go
passes TestExeccount 0
pass "the tests of udpfilter and execcount, and udpfilter's failed for a program that blocks nothing"
