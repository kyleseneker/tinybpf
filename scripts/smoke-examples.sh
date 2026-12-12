#!/usr/bin/env bash
# Runs the smoke check of every example that has one, examples/*/scripts/smoke.sh, or of the examples named, each of
# which runs its example and checks what it reports. Every check runs, and the script fails if any did.
#
# Usage: sudo ./scripts/smoke-examples.sh [--build | --run] [example ...]
#
#   --build  only build each example and the commands its check runs, which needs no root
#   --run    only run each check, on what --build built, as kernel-matrix.sh does in a VM booting another kernel
#
# Environment:
#   TINYBPF_BIN  the tinybpf that builds the examples; by default, one this script builds from this checkout
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

export SMOKE_STEP=""
case "${1:-}" in
  --build) SMOKE_STEP=build; shift ;;
  --run) SMOKE_STEP=run; shift ;;
esac

names=("$@")
if (( ${#names[@]} == 0 )); then
  for check in "${REPO_ROOT}"/examples/*/scripts/smoke.sh; do
    names+=("$(basename "$(dirname "$(dirname "${check}")")")")
  done
fi

if [[ "${SMOKE_STEP}" != run && -z "${TINYBPF_BIN:-}" ]]; then
  TINYBPF_BIN="$(mktemp -d)/tinybpf"
  (cd "${REPO_ROOT}" && go build -o "${TINYBPF_BIN}" ./cmd/tinybpf)
fi
export TINYBPF_BIN

# prefix writes each line it reads as it reads it, after PREFIX.
prefix() {
  local line
  while IFS= read -r line; do
    echo "$1${line}"
  done
}

echo "smoke: kernel $(uname -r)"
failed=()
for name in "${names[@]}"; do
  if ! bash "${REPO_ROOT}/examples/${name}/scripts/smoke.sh" 2>&1 | prefix "smoke ${name}: "; then
    failed+=("${name}")
  fi
done

if (( ${#failed[@]} > 0 )); then
  echo "smoke: ${#failed[@]} of ${#names[@]} failed: ${failed[*]}"
  exit 1
fi
if [[ "${SMOKE_STEP}" == build ]]; then
  echo "smoke: all ${#names[@]} built"
else
  echo "smoke: all ${#names[@]} passed"
fi
