#!/usr/bin/env python3
"""Print only fixed, non-secret guest upgrade failure/stage markers."""
import sys
from pathlib import Path

STAGES = {
    'UPGRADE-STAGE: baseline-package',
    'UPGRADE-STAGE: baseline-service',
    'UPGRADE-STAGE: baseline-enrollment',
    'UPGRADE-STAGE: baseline-state',
}
FAILURES = {
    'FAIL: baseline APK not installed',
    'FAIL: baseline NB_STATE_DIR lacks default.json or profiles.v1',
    'FAIL: baseline daemon/CLI version unavailable',
    'FAIL: baseline daemon/CLI version mismatch',
    'FAIL: baseline state invalid',
    'FAIL: baseline overlay IP missing',
    'FAIL: NetBird state/profile continuity invalid',
}


def main(path):
    lines = Path(path).read_text(errors='replace').splitlines()
    markers = STAGES | FAILURES
    safe = [marker for line in lines for marker in markers if marker in line]
    for line in safe[-8:]:
        print(line)
    if not safe:
        print('guest baseline failed without a recognized safe marker')


if __name__ == '__main__':
    main(sys.argv[1])
