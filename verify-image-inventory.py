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
    for name in ('python3-light', 'python3-base'):
        found = [record for record in records if any(line == f'P:{name}' for line in record)]
        if len(found) != 1 or len([line for line in found[0] if line.startswith('V:')]) != 1:
            raise ValueError(f'installed inventory missing unique {name}')
    if not (root / 'usr/bin/python3').exists():
        raise ValueError('installed interpreter unavailable')
    libraries = list((root / 'usr/lib').glob('python3.*'))
    for module in ('json', 'pathlib', 're', 'subprocess', 'dataclasses', 'enum', 'typing', 'stat'):
        if not any((library / (module + '.py')).exists() or (library / (module + '.pyc')).exists()
                   or (library / module / '__init__.py').exists()
                   or (library / module / '__init__.pyc').exists()
                   or list(library.glob(module + '.*.so')) for library in libraries):
            raise ValueError(f'installed interpreter module unavailable: {module}')


if __name__ == '__main__':
    try:
        verify(*sys.argv[1:])
    except (OSError, ValueError, TypeError) as error:
        sys.exit(f'installed inventory verification failed: {error}')
