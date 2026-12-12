#!/usr/bin/env bash
# Build every example with tinybpf, validate each ELF, and (on Linux) load it
# with `bpftool prog load` so the kernel verifier checks it.
#
# Usage: TINYBPF_BIN=/path/to/tinybpf ./scripts/verify-examples.sh [--build-only]
#
#   --build-only  Build and validate only (macOS, or hosts without bpftool/root).
#
# Requires TinyGo, LLVM, and for loading: bpftool and sudo.
set -uo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_ONLY=false
for arg in "$@"; do
  case "$arg" in
    --build-only) BUILD_ONLY=true ;;
    *) echo "unknown flag: $arg" >&2; exit 2 ;;
  esac
done

if [[ -z "${TINYBPF_BIN:-}" ]]; then
  echo "error: TINYBPF_BIN must point at a built tinybpf binary" >&2
  exit 2
fi

group() { [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::group::$1" || echo "--- $1"; }
endgroup() { [[ -n "${GITHUB_ACTIONS:-}" ]] && echo "::endgroup::"; return 0; }

output_of() {
  sed -n 's/.*"output"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$1" | head -1
}

bpffs=/sys/fs/bpf
if ! $BUILD_ONLY && ! mountpoint -q "${bpffs}"; then
  sudo mount -t bpf bpf "${bpffs}"
fi

passed=0
failures=()

for dir in "${REPO_ROOT}"/examples/*/; do
  name="$(basename "$dir")"
  group "${name}"

  if ! "${dir}scripts/build.sh"; then
    echo "  FAIL: build"
    failures+=("${name} (build)")
    endgroup
    continue
  fi

  obj="${dir}$(output_of "${dir}tinybpf.json")"
  if ! "${TINYBPF_BIN}" verify "${obj}"; then
    echo "  FAIL: ELF validation of ${obj}"
    failures+=("${name} (validate)")
    endgroup
    continue
  fi

  if ! $BUILD_ONLY && grep -q ' \.struct_ops\.link ' <<<"$(readelf -SW "${obj}")"; then
    # A struct_ops object: bpftool registers its maps with the kernel through libbpf, loading any programs, and pins
    # a link for each; removing the links unregisters them.
    links="${bpffs}/tinybpf_${name}_links"
    sudo rm -rf "${links}" && sudo mkdir -p "${links}"
    if ! log=$(sudo bpftool struct_ops register "${obj}" "${links}" 2>&1); then
      echo "  FAIL: kernel rejected ${name}"
      echo "${log}"
      failures+=("${name} (struct_ops register)")
      sudo rm -rf "${links}"
      endgroup
      continue
    fi
    echo "${log}" | sed 's/^/    /'
    sudo rm -rf "${links}"
  elif ! $BUILD_ONLY; then
    pin="${bpffs}/tinybpf_${name}"
    sudo rm -f "${pin}" 2>/dev/null || true
    # bpftool infers the program type from the libbpf-style section name.
    if ! log=$(sudo bpftool prog load "${obj}" "${pin}" 2>&1); then
      echo "  FAIL: verifier rejected ${name}"
      echo "${log}"
      failures+=("${name} (verifier)")
      endgroup
      continue
    fi
    sudo bpftool prog show pinned "${pin}" 2>&1 | sed 's/^/    /' || true
    sudo rm -f "${pin}" 2>/dev/null || true
  fi

  echo "  PASS: ${name}"
  passed=$((passed + 1))
  endgroup
done

echo ""
echo "============================================="
mode="built, validated, and verifier-loaded"
$BUILD_ONLY && mode="built and validated"
echo " ${passed} examples ${mode}; ${#failures[@]} failed"
echo " Host: $(uname -sr) $(uname -m)"
echo "============================================="
if (( ${#failures[@]} > 0 )); then
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
