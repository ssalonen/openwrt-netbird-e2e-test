#!/usr/bin/env python3
"""Fail closed unless ImageBuilder installed exactly the selected NetBird APK."""
import re
import sys
from pathlib import Path


def verify(path, version, release):
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version) or not re.fullmatch(r'[0-9]+', release):
        raise ValueError('invalid expected NetBird version/release')
    lines = Path(path).read_text().splitlines()
    installed = [line for line in lines if line == 'netbird' or line.startswith('netbird ')]
    expected = f'netbird - {version}-r{release}'
    if installed != [expected]:
        raise ValueError(f'image manifest must contain exactly one {expected}; found {len(installed)} NetBird entries')


if __name__ == '__main__':
    try:
        verify(*sys.argv[1:])
    except (OSError, ValueError, TypeError) as error:
        sys.exit(f'image manifest verification failed: {error}')
