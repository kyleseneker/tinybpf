#!/usr/bin/env bash
# Checks docs/tutorial.md: its program, tinybpf.json, and command, taken from the page, must build, generate their
# loader, compile, and count a known program's execs; and the program without the nil check the page drops must
# build and be refused by the verifier as the page shows.
#
# Usage: sudo ./scripts/tutorial-smoke.sh
#
# The project uses this checkout of tinybpf, as scaffold-smoke.sh does.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
TUTORIAL="${REPO_ROOT}/docs/tutorial.md"

if [[ "${EUID}" -ne 0 ]]; then
  echo "tutorial smoke test needs root privileges" >&2
  exit 1
fi

WORK="$(mktemp -d)"
RUN_PID=""
trap 'kill "${RUN_PID}" >/dev/null 2>&1 || true; rm -rf "${WORK}"' EXIT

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
LOG="${WORK}/execcount.log"
./execcount >"${LOG}" 2>&1 &
RUN_PID=$!
sleep 1
for _ in $(seq 1 50); do "${WORK}/tutorialprobe"; done
sleep 2.5
kill -INT "${RUN_PID}"
wait "${RUN_PID}"

if ! grep -Eq '^  tutorialprobe +50$' "${LOG}"; then
  echo "tutorial smoke failed: execcount didn't count 50 execs of tutorialprobe" >&2
  cat "${LOG}" >&2
  exit 1
fi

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
  echo "tutorial smoke failed: the program without its nil check loaded" >&2
  exit 1
fi
if ! grep -q "R0 invalid mem access 'map_value_or_null'" "${LOG}"; then
  echo "tutorial smoke failed: the verifier refused the program without its nil check otherwise" >&2
  cat "${LOG}" >&2
  exit 1
fi
echo "tutorial smoke passed: 50 execs of tutorialprobe counted, and the program without its nil check refused"
