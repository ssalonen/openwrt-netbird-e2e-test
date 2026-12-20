"""Guest APK inventory and private-state proof primitives.

No raw package database, key, URL, or subprocess diagnostic reaches an
exception. The guest's sha256sum utility avoids OpenWrt's split _hashlib/ssl.
"""

import json
import os
import re
import stat
import subprocess
from pathlib import Path


class GuestFailure(Exception):
    """Fixed, non-sensitive failure code for guest proof callers."""

    _CODES = frozenset(('status-versions-invalid', 'status-transport-invalid',
                        'package-invalid', 'state-invalid', 'payload-invalid'))

    def __init__(self, code):
        if code not in self._CODES:
            raise ValueError('invalid-guest-failure-code')
        self.code = code
        super().__init__(code)


_PACKAGE_VERSION = re.compile(r'^([0-9]+\.[0-9]+\.[0-9]+)-r([0-9]+)$')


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


def _unique_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('duplicate-json-key')
        value[key] = item
    return value


def _safe_ancestry(path):
    if '..' in Path(path).parts:
        raise GuestFailure('state-invalid')
    path = Path(os.path.abspath(path))
    for part in (path, *path.parents):
        if part.is_symlink():
            raise GuestFailure('state-invalid')
    return path


def _json_file(path):
    value = None
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise GuestFailure('state-invalid')
        value = json.loads(path.read_text(), object_pairs_hook=_unique_pairs)
    except (OSError, UnicodeError, ValueError, TypeError):
        valid = False
    else:
        valid = True
    if not valid:
        # JSONDecodeError.doc contains the entire private file. Never chain it.
        raise GuestFailure('state-invalid')
    return value


def _digest(value):
    digest = None
    try:
        result = subprocess.run(['sha256sum'], input=value.encode(), stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, check=True)
        digest = result.stdout.split(b' ', 1)[0].decode('ascii')
    except (OSError, UnicodeError, subprocess.SubprocessError, ValueError):
        pass
    if digest is None or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise GuestFailure('state-invalid')
    return digest


def _state(root):
    root = _safe_ancestry(root)
    default = _json_file(root / 'default.json')
    if not isinstance(default, dict):
        raise GuestFailure('state-invalid')
    profiles = root / 'profiles.v1'
    outcome = None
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
        outcome = (_digest(key), _digest(scheme + '|' + host), inode)
    except (OSError, KeyError, TypeError, ValueError):
        pass
    if outcome is None:
        raise GuestFailure('state-invalid')
    return outcome


class StateSnapshot:
    """Digest-only identity checkpoint, persistent across guest process restarts."""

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

    def save(self, path: Path) -> None:
        """Atomically replace a private 0600 digest-only checkpoint."""
        path = _safe_ancestry(path.parent) / path.name
        temporary = path.with_name('.checkpoint-' + os.urandom(16).hex())
        fd = None
        try:
            if path.is_symlink():
                raise GuestFailure('state-invalid')
            if path.exists():
                old = path.stat()
                if not stat.S_ISREG(old.st_mode) or old.st_nlink != 1 or stat.S_IMODE(old.st_mode) != 0o600:
                    raise GuestFailure('state-invalid')
            fields = (self._key_digest, self._url_digest,
                      str(self._inode) if self._inode is not None else 'absent',
                      str(self._migrated_inode) if self._migrated_inode is not None else 'absent')
            content = ('v1\n' + ' '.join(fields) + '\n').encode('ascii')
            if _CHECKPOINT.fullmatch(content) is None:
                raise GuestFailure('state-invalid')
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                fd = None
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
        except (OSError, UnicodeError, ValueError):
            failed = True
        else:
            failed = False
        finally:
            if fd is not None:
                os.close(fd)
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
        if failed:
            raise GuestFailure('state-invalid')

    @classmethod
    def load(cls, path: Path) -> 'StateSnapshot':
        """Reject noncanonical, duplicated or non-private checkpoints."""
        path = _safe_ancestry(path.parent) / path.name
        fields = None
        fd = None
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1 or info.st_size > 256):
                raise GuestFailure('state-invalid')
            with os.fdopen(fd, 'rb') as stream:
                fd = None
                content = stream.read(257)
            fields = _CHECKPOINT.fullmatch(content)
        except (OSError, ValueError):
            pass
        finally:
            if fd is not None:
                os.close(fd)
        if fields is None:
            raise GuestFailure('state-invalid')
        original = None if fields[3] == b'absent' else int(fields[3])
        migrated = None if fields[4] == b'absent' else int(fields[4])
        if original is not None and migrated is not None:
            raise GuestFailure('state-invalid')
        snapshot = cls(fields[1].decode('ascii'), fields[2].decode('ascii'), original)
        snapshot._migrated_inode = migrated
        return snapshot


_CHECKPOINT = re.compile(rb'v1\n([0-9a-f]{64}) ([0-9a-f]{64}) (absent|[1-9][0-9]*) (absent|[1-9][0-9]*)\n')
