#!/usr/bin/env python3
"""Print only fixed, non-secret guest upgrade failure/stage markers."""
import re
import sys
from pathlib import Path

STAGES = {
    'UPGRADE-STAGE: baseline-package',
    'UPGRADE-STAGE: baseline-service',
    'UPGRADE-STAGE: baseline-enrollment',
    'UPGRADE-STAGE: baseline-state',
    'UPGRADE-STAGE: baseline-p2p',
    'UPGRADE-BASELINE-P2P-PASS',
    'UPGRADE-IN-PLACE-PASS',
    'UPGRADE-KEYLESS-PASS',
}
FAILURES = {
    'FAIL: baseline APK not installed',
    'FAIL: baseline NB_STATE_DIR lacks default.json',
    'FAIL: baseline daemon/CLI version unavailable',
    'FAIL: baseline daemon/CLI version mismatch',
    'FAIL: baseline state invalid',
    'FAIL: baseline overlay IP missing',
    'FAIL: baseline P2P transfer not established',
    'FAIL: NetBird state/profile continuity invalid',
    'FAIL: candidate daemon/CLI version mismatch',
    'FAIL: state invalid after restart',
    'FAIL: state invalid after P2P transfer',
    'FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch',
    'FAIL: Relayed target-peer transport or upgrade-relay-nonce payload mismatch',
}
FETCH_REASONS = {
    'management-not-connected', 'signal-not-connected',
    'target-ip-not-in-status', 'required-transport-not-in-status',
    'target-transport-parser-rejected', 'payload-unavailable-or-transport-changed',
}


def main(path):
    lines = Path(path).read_text(errors='replace').splitlines()
    markers = STAGES | FAILURES | {'E2E-FETCH-DIAG: ' + reason for reason in FETCH_REASONS}
    safe = [marker for line in lines for marker in markers if marker in line]
    for line in lines:
        measured = re.search(r'E2E-CANDIDATE-ACTUAL: (?:unavailable|[0-9]+\.[0-9]+\.[0-9]+ [0-9]+\.[0-9]+\.[0-9]+)', line)
        if measured:
            safe.append(measured.group(0))
    for line in safe[-8:]:
        print(line)
    if not safe:
        print('guest baseline failed without a recognized safe marker')


if __name__ == '__main__':
    main(sys.argv[1])
