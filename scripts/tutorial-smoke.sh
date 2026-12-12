#!/usr/bin/env bash
# Checks docs/tutorial.md: its program, tinybpf.json, and command, taken from the page, must build, generate their
# loader, compile, and count a known program's execs; and the program without the nil check the page drops must
# build and be refused by the verifier as the page shows.
#
# Usage: sudo ./scripts/tutorial-smoke.sh
#
# The project uses this checkout of tinybpf, as scaffold-smoke.sh does.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/lib.sh"
need_bpf
TUTORIAL="${REPO_ROOT}/docs/tutorial.md"
LOG="${WORK}/execcount.log"

# block LANG N prints the Nth (from 0) code block fenced as LANG in the tutorial.
block() {
  awk -v lang="$1" -v want="$2" '
    $0 == "```" lang { n++; if (n - 1 == want) { on = 1; next } }
    on && /^```$/ { exit }
    on { print }
  ' "${TUTORIAL}"
}

mkdir -p "${WORK}/execcount"
cd "${WORK}/execcount"
go mod init execcount
go mod edit -require=github.com/kyleseneker/tinybpf@v0.0.0 -replace="github.com/kyleseneker/tinybpf=${REPO_ROOT}" \
  -tool=github.com/kyleseneker/tinybpf/cmd/tinybpf
go mod tidy
go tool tinybpf init execcount
block go 0 >bpf/execcount.go
block json 0 >tinybpf.json
block go 1 >main.go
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
block go 2 >"${WORK}/nocheck"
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
