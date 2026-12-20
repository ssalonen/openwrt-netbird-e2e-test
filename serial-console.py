#!/usr/bin/env python3
"""Passively capture a disposable OpenWrt guest's serial E2E result."""
import socket
import os
import sys
import time
from pathlib import Path

SOCKET = sys.argv[1]
LOG = Path(sys.argv[2])


def main():
    timeout = int(os.environ.get('SERIAL_TIMEOUT', '480'))
    if not 1 <= timeout <= 1800:
        raise ValueError('invalid passive serial deadline')
    deadline = time.monotonic() + timeout
    buffer = b""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock, LOG.open("wb") as log:
        sock.settimeout(1)
        sock.connect(SOCKET)
        while time.monotonic() < deadline:
            try:
                chunk = sock.recv(8192)
            except socket.timeout:
                continue
            if not chunk:
                raise RuntimeError("serial console closed")
            log.write(chunk)
            log.flush()
            buffer += chunk
            while b'\n' in buffer:
                record, buffer = buffer.split(b'\n', 1)
                record = record.removesuffix(b'\r')
                if record == b'RELAY-OVERLAY-PASS':
                    return
                if record.startswith(b'FAIL: '):
                    raise RuntimeError("guest reported an E2E failure")
            buffer = buffer[-16384:]
        raise TimeoutError("serial console timed out")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, TimeoutError) as error:
        print(f"serial-console: {error}", file=sys.stderr)
        sys.exit(1)
