#!/usr/bin/env python3
"""Check ImageBuilder's installed rootfs APK database (not APK byte identity)."""
import re
import sys
from pathlib import Path


def verify(imagebuilder, target_dir, version, release):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) or not re.fullmatch(r'[0-9]+', release):
        raise ValueError('invalid expected NetBird version/release')
    ib = Path(imagebuilder).resolve(strict=True)
    root = Path(target_dir).resolve(strict=True)
    db = (root / 'lib/apk/db/installed').resolve(strict=True)
    if not root.is_relative_to(ib) or not db.is_relative_to(root):
        raise ValueError('installed inventory lies outside ImageBuilder target root')
    records = [record.splitlines() for record in db.read_text().split('\n\n')]
    netbird = [record for record in records if any(line == 'P:netbird' for line in record)]
    expected = f'{version}-r{release}'
    if len(netbird) != 1 or [line for line in netbird[0] if line.startswith('P:')] != ['P:netbird'] or [line for line in netbird[0] if line.startswith('V:')] != [f'V:{expected}']:
        raise ValueError(f'installed inventory must contain exactly one NetBird {expected}; found {len(netbird)} records')


if __name__ == '__main__':
    try:
        verify(*sys.argv[1:])
    except (OSError, ValueError, TypeError) as error:
        sys.exit(f'installed inventory verification failed: {error}')
