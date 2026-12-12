"""Bounded guest status, APK inventory and private-state proof primitives.

No raw status, package database, key, URL, or subprocess diagnostic reaches an
exception. The guest's sha256sum utility avoids OpenWrt's split _hashlib/ssl.
"""

import json
import re
import subprocess
from pathlib import Path


class GuestFailure(Exception):
    """Fixed, non-sensitive failure code for guest proof callers."""

    _CODES = frozenset(('status-versions-invalid', 'status-transport-invalid',
                        'package-invalid', 'state-invalid'))

    def __init__(self, code):
        if code not in self._CODES:
            raise ValueError('invalid-guest-failure-code')
        self.code = code
        super().__init__(code)


_VERSION = re.compile(r'^\s*(Daemon version|CLI version):\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$')
_IP = re.compile(r'^NetBird IP:\s*(100\.[0-9]+\.[0-9]+\.[0-9]+)(?:/[0-9]+)?\s*$')
_PEER = re.compile(r'^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+:$')
_PACKAGE_VERSION = re.compile(r'^([0-9]+\.[0-9]+\.[0-9]+)-r([0-9]+)$')


def parse_versions(status: str) -> tuple[str, str]:
    """Require one exact measured daemon and CLI version, independently."""
    found = {}
    for line in status.splitlines():
        if re.match(r'^\s*(?:Daemon version|CLI version):', line):
            match = _VERSION.fullmatch(line)
            if match is None or match[1] in found:
                raise GuestFailure('status-versions-invalid')
            found[match[1]] = match[2]
    if set(found) != {'Daemon version', 'CLI version'}:
        raise GuestFailure('status-versions-invalid')
    return found['Daemon version'], found['CLI version']


def target_transport(status: str, peer_ip: str) -> str:
    """Measure the one connected target peer, with both control links up."""
    if not re.fullmatch(r'100\.[0-9]+\.[0-9]+\.[0-9]+', peer_ip):
        raise GuestFailure('status-transport-invalid')
    management = signal = False
    peers = False
    current = None
    matches = []

    def finish():
        if current is not None and current['ip'] == peer_ip:
            matches.append(current)

    for line in status.splitlines():
        if re.match(r'^\s*Management:\s*Connected(?:\s|$)', line):
            management = True
        if re.match(r'^\s*Signal:\s*Connected(?:\s|$)', line):
            signal = True
        if line.startswith('Peers detail:'):
            if peers:
                raise GuestFailure('status-transport-invalid')
            peers = True
            continue
        if not peers:
            continue
        if re.match(r'^\s*(?:Events:|OS:|Daemon version:)', line):
            finish()
            peers = False
            current = None
            continue
        item = line.strip()
        if _PEER.fullmatch(item):
            finish()
            current = {'ip': None, 'connected': False, 'transport': None, 'duplicate': False}
            continue
        if current is None:
            continue
        if item.startswith('NetBird IP:'):
            ip = _IP.fullmatch(item)
            if current['ip'] is not None:
                current['duplicate'] = True
            current['ip'] = ip[1] if ip else None
        elif item.startswith('Status:'):
            if current['connected']:
                current['duplicate'] = True
            current['connected'] = bool(re.match(r'^Status:\s*Connected(?:\s|$)', item))
        elif item.startswith('Connection type:'):
            if current['transport'] is not None:
                current['duplicate'] = True
            value = re.fullmatch(r'Connection type:\s*(P2P|Relayed)\s*', item)
            current['transport'] = value[1] if value else None
    if peers:
        finish()
    if (not management or not signal or len(matches) != 1 or matches[0]['duplicate']
            or not matches[0]['connected'] or matches[0]['transport'] is None):
        raise GuestFailure('status-transport-invalid')
    return matches[0]['transport']


def installed_package(db: str, name: str) -> tuple[str, str]:
    """Read an exact, unique installed APK package record and release."""
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_+.-]*', name):
        raise GuestFailure('package-invalid')
    records = []
    for paragraph in re.split(r'\n\s*\n', db):
        fields = [line[2:] for line in paragraph.splitlines() if line.startswith('P:')]
        if name in fields:
            versions = [line[2:] for line in paragraph.splitlines() if line.startswith('V:')]
            if len(fields) != 1 or len(versions) != 1:
                raise GuestFailure('package-invalid')
            records.append(versions[0])
    if len(records) != 1:
        raise GuestFailure('package-invalid')
    version = _PACKAGE_VERSION.fullmatch(records[0])
    if version is None:
        raise GuestFailure('package-invalid')
    return version[1], version[2]


def _json_file(path):
    value = None
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise GuestFailure('state-invalid')
        value = json.loads(path.read_text())
    except (OSError, UnicodeError, ValueError, TypeError):
        valid = False
    else:
        valid = True
    if not valid:
        # JSONDecodeError.doc contains the entire private file. Never chain it.
        raise GuestFailure('state-invalid')
    return value


def _digest(value):
    try:
        result = subprocess.run(['sha256sum'], input=value.encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True)
        digest = result.stdout.split(b' ', 1)[0].decode('ascii')
        if not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise GuestFailure('state-invalid')
        return digest
    except (OSError, UnicodeError, subprocess.SubprocessError, ValueError):
        raise GuestFailure('state-invalid') from None


def _state(root):
    default = _json_file(root / 'default.json')
    if not isinstance(default, dict):
        raise GuestFailure('state-invalid')
    profiles = root / 'profiles.v1'
    try:
        if profiles.is_symlink() or (profiles.exists() and not profiles.is_dir()):
            raise GuestFailure('state-invalid')
        inode = profiles.stat().st_ino if profiles.is_dir() else None
        if inode is not None:
            for path in profiles.iterdir():
                if path.name.endswith('.json') or path.name == '.migrated':
                    _json_file(path)
        key = default['PrivateKey']
        scheme = default['ManagementURL']['Scheme']
        host = default['ManagementURL']['Host']
        if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9+/=]+', key)
                or scheme not in ('http', 'https') or not isinstance(host, str) or not host):
            raise GuestFailure('state-invalid')
        return _digest(key), _digest(scheme + '|' + host), inode
    except (OSError, KeyError, TypeError, ValueError):
        raise GuestFailure('state-invalid') from None


class StateSnapshot:
    """In-memory high-entropy identity digests and directory continuity."""

    def __init__(self, key_digest, url_digest, inode):
        self._key_digest = key_digest
        self._url_digest = url_digest
        self._inode = inode
        self._migrated_inode = None

    @classmethod
    def capture(cls, root: Path) -> 'StateSnapshot':
        return cls(*_state(root))

    def verify(self, root: Path, migrated: bool) -> None:
        key_digest, url_digest, inode = _state(root)
        if key_digest != self._key_digest or url_digest != self._url_digest:
            raise GuestFailure('state-invalid')
        if self._inode is not None:
            if inode != self._inode:
                raise GuestFailure('state-invalid')
        elif migrated:
            if inode is None or (self._migrated_inode is not None and inode != self._migrated_inode):
                raise GuestFailure('state-invalid')
            self._migrated_inode = inode
