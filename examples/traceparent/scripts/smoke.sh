#!/usr/bin/env bash
# Receives HTTP/1 requests over IPv4 and IPv6 and checks the line traceparent prints for each that has a trace context:
# one received whole, one received 20 bytes at a time, whose scan is kept from one receive to the next, one received
# into several buffers, and one whose header is past the 1024 bytes the scan reads at a time. Then it checks that
# requests without a valid traceparent header, one with it only in its body, and one with it past the 16 KiB of headers
# the programs scan give no line, and that a request from the address and port of a connection reset in the middle of
# its headers gives its own.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example traceparent
LOG="${WORK}/traceparent.log"

# requests sends each request to a socket of its own on port 40501 and receives it. The trace and parent ids of the
# request of case N are N, and its flags N modulo 256.
requests() {
  python3 - <<'PY'
import socket
import struct

PORT = 40501


def exchange(request, receive, family=socket.AF_INET, address="127.0.0.1", port=0):
    """Sends request over a connection of its own, from port unless it is 0, calls receive on the other end until it has
    received it all, and resets the connection, which leaves the port free."""
    with socket.socket(family) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((address, PORT))
        listener.listen()
        client = socket.create_connection((address, PORT), source_address=(address, port))
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        server, _ = listener.accept()
        with server:
            client.sendall(request)
            received = 0
            while received < len(request):
                received += receive(server)
            client.close()


def request(headers, body=b""):
    return b"POST /traced HTTP/1.1\r\nHost: tinybpf.test\r\n" + headers + b"\r\n" + body


def traceparent(n, version="00", name="traceparent"):
    return f"{name}: {version}-{n:032x}-{n:016x}-{n % 256:02x}\r\n".encode()


def whole(s):
    return len(s.recv(65536))


def pieces(s):
    return len(s.recv(20))


def buffers(s):
    return s.recvmsg_into([bytearray(30), bytearray(50), bytearray(65536)])[0]


def padding(n):
    return b"X-Padding: " + b"a" * n + b"\r\n"


exchange(request(traceparent(0x101)), whole)
exchange(request(traceparent(0x102, name="Traceparent")), whole, socket.AF_INET6, "::1")
exchange(request(padding(100) + traceparent(0x103)), pieces)
exchange(request(traceparent(0x104)), buffers)
exchange(request(padding(9000) + traceparent(0x105)), whole)
exchange(request(traceparent(0x201))[:80], whole, port=40502)
exchange(request(traceparent(0x106)), whole, port=40502)

exchange(request(b"X-Value: " + traceparent(0x202)), whole)
exchange(request(b"", body=traceparent(0x203)), whole)
exchange(request(traceparent(0x204, version="ff")), whole)
exchange(request(traceparent(0x205)[:-5] + b"\r\n"), whole)
exchange(request(traceparent(0)), whole)
exchange(request(padding(16384) + traceparent(0x206)), whole)
PY
}

# check N LOCAL PEER fails unless traceparent printed the request of case N, received on LOCAL from an address that
# matches PEER.
check() {
  local value
  value="$(printf '00-%032x-%016x-%02x' "$1" "$1" $(( $1 % 256 )))"
  grep -Eq "^[0-9:]{8} [0-9]+ +python3 +$2 +$3 +${value}$" "${LOG}" || fail "no line for $2 with ${value}"
}

loopback
start traceparent "${BUILD_DIR}/traceparent" --object "${OBJ}"
ready "${PID}" grep -q "^TIME" "${LOG}"
requests
sleep 0.5
stop "${PID}"

check 0x101 '127\.0\.0\.1:40501' '127\.0\.0\.1:[0-9]+'
check 0x102 '\[::1\]:40501' '\[::1\]:[0-9]+'
check 0x103 '127\.0\.0\.1:40501' '127\.0\.0\.1:[0-9]+'
check 0x104 '127\.0\.0\.1:40501' '127\.0\.0\.1:[0-9]+'
check 0x105 '127\.0\.0\.1:40501' '127\.0\.0\.1:[0-9]+'
check 0x106 '127\.0\.0\.1:40501' '127\.0\.0\.1:40502'
lines="$(grep -c ':40501 ' "${LOG}")"
[[ "${lines}" -eq 6 ]] || fail "${lines} lines, want 6: a request without a trace context gave one"
pass "the trace context of each request with one, on $(uname -r): $(grep -m1 ':40501 ' "${LOG}")"
