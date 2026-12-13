#!/usr/bin/env bash
# Mounts an ext4 file system on a loop device, opens, writes, syncs, reads, and
# stats a file on it while fsdist traces ext4, and checks that fsdist printed a
# histogram of each operation, timed by the fentry and fexit programs where the
# kernel can attach them and by the kprobes where it cannot. Then it checks that
# --pid filters in the kernel, and --milliseconds, --timestamp, and an interval
# and count.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example fsdist
LOG="${WORK}/fsdist.log"

# The file system, in $WORK, is unmounted on exit, before $WORK is removed.
MNT=""
undo() {
  if [[ -n "${MNT}" ]]; then
    umount "${MNT}"
  fi
  cleanup
}
trap undo EXIT

# ops N opens the file f on the file system, writes, syncs, and reads it, and stats it, N times.
ops() {
  python3 - "${MNT}/f" "$1" <<'EOF'
import os, sys
path, n = sys.argv[1], int(sys.argv[2])
for _ in range(n):
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o644)
    os.pwrite(fd, b"x" * 4096, 0)
    os.fsync(fd)
    os.pread(fd, 4096, 0)
    os.close(fd)
    os.stat(path)
EOF
}

# reported OP succeeds if fsdist printed a histogram of the operation OP.
reported() {
  grep -qx "operation = '$1'" "${LOG}"
}

# attached prints which programs time reads: fentry and fexit, or kprobe and kretprobe.
attached() {
  bpftool prog show | awk '$3 == "name" && $4 ~ /^file_read_/ {
    print ($2 == "tracing") ? "fentry and fexit" : "kprobe and kretprobe"
    exit
  }'
}

truncate -s 64M "${WORK}/ext4.img"
mkfs.ext4 -q -F "${WORK}/ext4.img"
mkdir "${WORK}/mnt"
mount -o loop "${WORK}/ext4.img" "${WORK}/mnt"
MNT="${WORK}/mnt"

start fsdist "${BUILD_DIR}/fsdist" --object "${OBJ}" --type ext4
ready "${PID}" grep -q "^Tracing ext4 operation latency" "${LOG}"
KIND="$(attached)"
ops 20
stop "${PID}"
for op in read write open fsync getattr; do
  reported "${op}" || fail "no histogram of ${op}"
done
grep -q "usecs .* : count .*distribution" "${LOG}" || fail "no histogram in usecs"
pass "a histogram of each ext4 operation, timed by ${KIND}, on $(uname -r)"

# The statter stops itself until fsdist traces it, then stats f with a builtin, so it does nothing else on ext4.
ops 1
start statter bash -c 'kill -STOP $$; for _ in {1..20}; do [[ -e "$0" ]]; done' "${MNT}/f"
STATTER=${PID}
ready "${STATTER}" stopped "${STATTER}"
start fsdist "${BUILD_DIR}/fsdist" --object "${OBJ}" --type ext4 --pid "${STATTER}" --milliseconds --timestamp 1 2
FSDIST=${PID}
ready "${FSDIST}" grep -q "^Tracing ext4 operation latency" "${LOG}"
kill -CONT "${STATTER}"
wait "${STATTER}" || fail "the statter exited with status $?"
ops 20
wait "${FSDIST}" || fail "fsdist exited with status $?"
reported getattr || fail "no histogram of the statter's stats"
for op in read write open fsync; do
  if reported "${op}"; then
    fail "a histogram of ${op}, which only another process did"
  fi
done
grep -q "msecs .* : count .*distribution" "${LOG}" || fail "no histogram in msecs, with --milliseconds"
[[ "$(grep -cE '^[0-9]{2}:[0-9]{2}:[0-9]{2} *$' "${LOG}")" -eq 2 ]] || fail "not 2 summaries with a time, with 1 2"
pass "--pid: only the stats of pid ${STATTER}, in msecs, in 2 summaries"
