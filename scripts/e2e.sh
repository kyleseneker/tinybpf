#!/usr/bin/env bash
# End-to-end Linux validation for tinybpf.
#
# Runs the minimal example through the toolchain by hand: TinyGo compile ->
# tinybpf link -> ELF validate -> bpftool prog load (verifier). Running the
# examples is scripts/smoke-examples.sh's job.
#
# Usage: sudo ./scripts/e2e.sh
#
# Environment:
#   TINYBPF  the tinybpf to link with; by default, go tool tinybpf, built from this checkout
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: this script requires Linux" >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "error: run as root (sudo ./scripts/e2e.sh)" >&2
  exit 1
fi

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/validate"

# Ensure Go and TinyGo build caches are writable when running as root.
export GOPATH="${GOPATH:-/tmp/go-validate}"
export GOCACHE="${GOCACHE:-/tmp/go-validate-cache}"
export HOME="${HOME:-/root}"
mkdir -p "${GOPATH}" "${GOCACHE}"
LOG_DIR="${BUILD_DIR}/logs"
PIN_PATH="/sys/fs/bpf/tinybpf_validate"
PASSED=0
FAILED=0
SKIPPED=0

mkdir -p "${BUILD_DIR}" "${LOG_DIR}"

pass() { echo "  PASS: $1"; PASSED=$((PASSED + 1)); }
fail() { echo "  FAIL: $1"; FAILED=$((FAILED + 1)); }
skip() { echo "  SKIP: $1"; SKIPPED=$((SKIPPED + 1)); }

cleanup() {
  rm -f "${PIN_PATH}" 2>/dev/null || true
}
trap cleanup EXIT

echo "============================================="
echo " tinybpf Linux validation"
echo " kernel: $(uname -r)"
echo " date:   $(date -Iseconds)"
echo "============================================="
echo ""

# --- Step 1: Build tinybpf ---
echo "[1/6] Building tinybpf..."
read -r -a TINYBPF_CMD <<<"${TINYBPF:-go tool tinybpf}"
if VERSION="$(cd "${REPO_ROOT}" && "${TINYBPF_CMD[@]}" version 2>&1)"; then
  pass "${VERSION}"
else
  echo "${VERSION}"
  fail "tinybpf build failed"
  exit 1
fi

# --- Step 2: TinyGo compile ---
echo ""
echo "[2/6] Compiling minimal with TinyGo..."
IR_FILE="${BUILD_DIR}/minimal.ll"
(
  cd "${REPO_ROOT}/examples/minimal" && \
  tinygo build \
    -gc=none \
    -scheduler=none \
    -panic=trap \
    -opt=0 \
    -o "${IR_FILE}" \
    ./bpf
) 2>&1 | tee "${LOG_DIR}/tinygo.log"
if [[ -f "${IR_FILE}" ]]; then
  pass "TinyGo produced IR ($(wc -l < "${IR_FILE}") lines)"
else
  fail "TinyGo did not produce IR"
  exit 1
fi

# --- Step 3: tinybpf full pipeline ---
echo ""
echo "[3/6] Running tinybpf pipeline..."
OBJ="${BUILD_DIR}/minimal.bpf.o"
(cd "${REPO_ROOT}" && "${TINYBPF_CMD[@]}" link \
  --input "${IR_FILE}" \
  --output "${OBJ}" \
  --section handle_tp=tp/syscalls/sys_enter_write \
  --keep-temp \
  --tmpdir "${BUILD_DIR}/intermediates" \
  --verbose) 2>&1 | tee "${LOG_DIR}/pipeline.log"
if [[ -f "${OBJ}" ]]; then
  pass "pipeline produced ${OBJ}"
else
  fail "pipeline did not produce output"
  exit 1
fi

# --- Step 4: ELF structure validation ---
echo ""
echo "[4/6] Validating ELF structure..."

FILE_OUT=$(file "${OBJ}")
echo "  file: ${FILE_OUT}"
if grep -q "ELF 64-bit LSB relocatable.*eBPF" <<<"${FILE_OUT}"; then
  pass "ELF type is eBPF relocatable"
else
  fail "unexpected ELF type"
fi

readelf -h "${OBJ}" > "${LOG_DIR}/readelf-header.log" 2>&1
MACHINE=$(grep "Machine:" "${LOG_DIR}/readelf-header.log" | head -1)
echo "  ${MACHINE}"
if grep -qi "bpf\|247" <<<"${MACHINE}"; then
  pass "ELF machine is EM_BPF"
else
  fail "wrong ELF machine type"
fi

readelf -SW "${OBJ}" > "${LOG_DIR}/readelf-sections.log" 2>&1
echo "  sections:"
grep -E 'tp/|\.bss|\.text' "${LOG_DIR}/readelf-sections.log" | while read -r line; do
  echo "    ${line}"
done

if grep -q "tp/syscalls/sys_enter_write" "${LOG_DIR}/readelf-sections.log"; then
  pass "tp/syscalls/sys_enter_write section present"
else
  fail "tp/syscalls/sys_enter_write section missing"
fi

# The loader-set variable myPid, which starts at zero.
if grep -q "\.bss" "${LOG_DIR}/readelf-sections.log"; then
  pass ".bss section present"
else
  fail ".bss section missing"
fi

# --- Step 5: bpftool prog load (verifier) ---
echo ""
echo "[5/6] Loading BPF program (verifier check)..."

if ! command -v bpftool >/dev/null 2>&1; then
  skip "bpftool not found"
else
  # Capture verifier log regardless of success/failure.
  VERIFIER_LOG="${LOG_DIR}/verifier.log"
  set +e
  bpftool prog load "${OBJ}" "${PIN_PATH}" 2>&1 | tee "${VERIFIER_LOG}"
  LOAD_RC=$?
  set -e

  if [[ $LOAD_RC -eq 0 ]]; then
    pass "bpftool prog load succeeded (verifier accepted)"
    bpftool prog show pinned "${PIN_PATH}" > "${LOG_DIR}/prog-show.log" 2>&1 || true
    echo "  $(head -1 "${LOG_DIR}/prog-show.log")"
  else
    fail "bpftool prog load failed (verifier rejected)"
    echo ""
    echo "--- verifier log ---"
    cat "${VERIFIER_LOG}"
    echo "--- end verifier log ---"
    echo ""
    echo "Try: bpftool prog load ${OBJ} ${PIN_PATH} 2>&1"
    echo "Intermediates preserved in: ${BUILD_DIR}/intermediates/"
  fi

  # Try verbose verifier log for diagnostics.
  VERIFIER_VERBOSE="${LOG_DIR}/verifier-verbose.log"
  bpftool -d prog load "${OBJ}" "${PIN_PATH}_verbose" > "${VERIFIER_VERBOSE}" 2>&1 || true
  rm -f "${PIN_PATH}_verbose" 2>/dev/null || true
fi

# --- Step 6: Summary ---
echo ""
echo "[6/6] Cleanup and summary..."
cleanup

echo ""
echo "============================================="
echo " Results: ${PASSED} passed, ${FAILED} failed, ${SKIPPED} skipped"
echo " Logs:    ${LOG_DIR}/"
echo " Kernel:  $(uname -r)"
echo "============================================="

if [[ ${FAILED} -gt 0 ]]; then
  echo ""
  echo "VALIDATION FAILED"
  exit 1
fi

echo ""
echo "VALIDATION PASSED"
