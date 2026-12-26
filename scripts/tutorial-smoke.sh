#!/usr/bin/env bash
# Checks docs/tutorial.md: its program, tinybpf.json, and command, taken from the page, must build, generate their
# loader, compile, and count a known program's execs; and the program without the nil check the page drops must
# build and be refused by the verifier as the page shows.
#
# Usage: sudo ./scripts/tutorial-smoke.sh
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
need_bpf
LOG="${WORK}/execcount.log"

project execcount
block tutorial.md go 0 >bpf/execcount.go
block tutorial.md json 0 >tinybpf.json
block tutorial.md go 1 >main.go
make build
make generate
go mod tidy
go build -o execcount .

# A program of a name nothing else runs, started often enough to be among the five most started.
cp /bin/true "${WORK}/tutorialprobe"
start execcount ./execcount
sleep 1
for _ in $(seq 1 50); do "${WORK}/tutorialprobe"; done
sleep 2.5
stop "${PID}" INT
grep -Eq '^  tutorialprobe +50$' "${LOG}" || fail "execcount didn't count 50 execs of tutorialprobe"

# The page drops the nil check by putting its next Go block in place of the if statement and what follows it, through
# the return after the Update.
block tutorial.md go 2 >"${WORK}/nocheck"
awk -v nocheck="${WORK}/nocheck" '
  /^\tif n := execs\.Lookup\(&comm\); n != nil \{$/ { while ((getline line < nocheck) > 0) print line; skip = 1; next }
  skip && updated && /^\treturn 0$/ { skip = 0; next }
  skip && /execs\.Update\(/ { updated = 1 }
  skip { next }
  { print }
' bpf/execcount.go >"${WORK}/execcount.go"
cp "${WORK}/execcount.go" bpf/execcount.go
make build
make generate
go build -o execcount .
if ./execcount >"${LOG}" 2>&1; then
  fail "the program without its nil check loaded"
fi
grep -q "R0 invalid mem access 'map_value_or_null'" "${LOG}" ||
  fail "the verifier refused the program without its nil check otherwise"
pass "50 execs of tutorialprobe counted, and the program without its nil check refused"
