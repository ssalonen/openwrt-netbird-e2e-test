"""Bounded guest status, APK inventory and private-state proof primitives.

No raw status, package database, key, URL, or subprocess diagnostic reaches an
exception. The guest's sha256sum utility avoids OpenWrt's split _hashlib/ssl.
"""

import json
import os
import re
import stat
import subprocess
from enum import Enum
from pathlib import Path


class ParserRejection(str, Enum):
    RECORD_CONTROL = 'record-control'
    CONTROL_PLANE = 'control-plane'
    PEER_HEADER_METADATA = 'peer-header-metadata'
    PEER_FIELD = 'peer-field'
    TARGET_STATE = 'target-state'
    OUTSIDE_FIELD = 'outside-field'
    OUTSIDE_SECTION = 'outside-section'


class OutsideSection(str, Enum):
    EVENTS = 'events'
    RELAYS = 'relays'
    NAMESERVERS = 'nameservers'
    SSH = 'ssh'
    HEADING = 'heading'
    UNKNOWN = 'unknown'


class SSHRejection(str, Enum):
    ENTRY_SHAPE = 'ssh-entry-shape'
    CONTINUATION_SHAPE = 'ssh-continuation-shape'
    TRANSITION_UNKNOWN = 'ssh-transition-unknown'

class SSHLineClass(str, Enum):
    PUBLIC_LABEL_MISSING_SEPARATOR = 'public-label-missing-separator'
    OTHER_COLON_LINE = 'other-colon-line'
    NONCOLON_LINE = 'noncolon-line'


class OutsideFieldLabel(str, Enum):
    OS = 'os'
    DAEMON_VERSION = 'daemon-version'
    CLI_VERSION = 'cli-version'
    PROFILE = 'profile'
    MANAGEMENT = 'management'
    SIGNAL = 'signal'
    RELAYS = 'relays'
    NAMESERVERS = 'nameservers'
    FQDN = 'fqdn'
    NETBIRD_IP = 'netbird-ip'
    NETBIRD_IPV6 = 'netbird-ipv6'
    INTERFACE_TYPE = 'interface-type'
    WIREGUARD_PORT = 'wireguard-port'
    QUANTUM_RESISTANCE = 'quantum-resistance'
    LAZY_CONNECTION = 'lazy-connection'
    SSH_SERVER = 'ssh-server'
    NETWORKS = 'networks'
    SESSION_EXPIRES = 'session-expires'
    PEERS_COUNT = 'peers-count'
    UNKNOWN = 'unknown'


_OUTSIDE_LABELS = {
    'OS': OutsideFieldLabel.OS, 'Daemon version': OutsideFieldLabel.DAEMON_VERSION,
    'CLI version': OutsideFieldLabel.CLI_VERSION, 'Profile': OutsideFieldLabel.PROFILE,
    'Management': OutsideFieldLabel.MANAGEMENT, 'Signal': OutsideFieldLabel.SIGNAL,
    'Relays': OutsideFieldLabel.RELAYS, 'Nameservers': OutsideFieldLabel.NAMESERVERS,
    'FQDN': OutsideFieldLabel.FQDN, 'NetBird IP': OutsideFieldLabel.NETBIRD_IP,
    'NetBird IPv6': OutsideFieldLabel.NETBIRD_IPV6,
    'Interface type': OutsideFieldLabel.INTERFACE_TYPE,
    'Wireguard port': OutsideFieldLabel.WIREGUARD_PORT,
    'Quantum resistance': OutsideFieldLabel.QUANTUM_RESISTANCE,
    'Lazy connection': OutsideFieldLabel.LAZY_CONNECTION,
    'SSH Server': OutsideFieldLabel.SSH_SERVER, 'Networks': OutsideFieldLabel.NETWORKS,
    'Session expires': OutsideFieldLabel.SESSION_EXPIRES,
    'Peers count': OutsideFieldLabel.PEERS_COUNT,
}


def outside_field_label(line: str) -> OutsideFieldLabel:
    """Classify exact public labels without retaining or exposing status content."""
    label, separator, _ = line.partition(': ')
    if not separator or any(not c.isprintable() for c in line):
        return OutsideFieldLabel.UNKNOWN
    return _OUTSIDE_LABELS.get(label, OutsideFieldLabel.UNKNOWN)

def ssh_transition_line_class(line: str) -> SSHLineClass:
    """Classify a rejected SSH boundary without retaining its label or value."""
    label, colon, _ = line.partition(':')
    if colon and label in _OUTSIDE_LABELS and not line.startswith(label + ': '):
        return SSHLineClass.PUBLIC_LABEL_MISSING_SEPARATOR
    return SSHLineClass.OTHER_COLON_LINE if colon else SSHLineClass.NONCOLON_LINE


class GuestFailure(Exception):
    """Fixed, non-sensitive failure code for guest proof callers."""

    _CODES = frozenset(('status-versions-invalid', 'status-transport-invalid',
                        'package-invalid', 'state-invalid', 'payload-invalid'))

    def __init__(self, code, category: ParserRejection | None = None,
                 outside_label: OutsideFieldLabel | None = None,
                 outside_section: OutsideSection | None = None,
                 ssh_rejection: SSHRejection | None = None,
                 ssh_line_class: SSHLineClass | None = None):
        if code not in self._CODES:
            raise ValueError('invalid-guest-failure-code')
        if category is not None and (code != 'status-transport-invalid' or not isinstance(category, ParserRejection)):
            raise ValueError('invalid-parser-category')
        if outside_label is not None and (category is not ParserRejection.OUTSIDE_FIELD
                                          or not isinstance(outside_label, OutsideFieldLabel)):
            raise ValueError('invalid-outside-label')
        if outside_section is not None and (category is not ParserRejection.OUTSIDE_SECTION
                                            or not isinstance(outside_section, OutsideSection)):
            raise ValueError('invalid-outside-section')
        if ssh_rejection is not None and (category is not ParserRejection.OUTSIDE_SECTION
                                          or outside_section is not OutsideSection.SSH
                                          or not isinstance(ssh_rejection, SSHRejection)):
            raise ValueError('invalid-ssh-rejection')
        if ssh_line_class is not None and (ssh_rejection is not SSHRejection.TRANSITION_UNKNOWN
                                           or not isinstance(ssh_line_class, SSHLineClass)):
            raise ValueError('invalid-ssh-line-class')
        self.code = code
        self.category = category
        self.outside_label = outside_label
        self.outside_section = outside_section
        self.ssh_rejection = ssh_rejection
        self.ssh_line_class = ssh_line_class
        super().__init__(code)


_VERSION = re.compile(r'^\s*(Daemon version|CLI version):\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$')
_IP = re.compile(r'^NetBird IP:\s*(100\.[0-9]+\.[0-9]+\.[0-9]+)(?:/[0-9]+)?\s*$')
_PEER = re.compile(r'^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+:$')
# Only NetBird's known peer metadata may be ignored; unknown lines could be
# malformed peer headers and must never inherit the preceding peer's fields.
_PEER_METADATA = re.compile(
    r'^(?:NetBird IPv6|Public key|Direct|ICE candidate \(Local/Remote\)|'
    r'ICE candidate endpoints \(Local/Remote\)|Relay server address|'
    r'Last connection update|Last WireGuard handshake|Quantum resistance|'
    r'Networks|Routes|Latency):.*$|^Transfer status \(received/sent\):?\s+\S.*$'
)
# FullDetailSummary in NetBird v0.82.0 appends Events then GeneralSummary.
# Only its known top-level labels are eligible outside Peers detail; the
# indented Events/Relays/Nameservers/SSH lines have separate section grammars.
# NetString renders a CIDR prefix or domains; GeneralSummary joins with ", ".
# Candidate domain characters are bounded by the line and separators; the
# identifier check below admits combining marks without admitting punctuation.
_NETWORK_LABEL = r'[^\s,./:]+'
_NETWORK_ROUTE = (r'(?:(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)/[0-9]{1,3}'
                  rf'|(?:\*\.)?{_NETWORK_LABEL}(?:\.{_NETWORK_LABEL})*)')
_STATUS_OUTSIDE_PEERS = re.compile(
    r'^OS: [A-Za-z0-9._/-]+(?: \(ARMv[0-9]+\))?$|'
    r'^(?:Daemon version|CLI version): (?:[0-9]+\.[0-9]+\.[0-9]+|N/A|development)$|'
    r'^Profile: [^\r\n]*$|'
    r'^(?:Relays|Nameservers): (?:[0-9]+/[0-9]+ Available)?$|'
    r'^FQDN: [A-Za-z0-9._-]*$|'
    r'^NetBird IP: (?:N/A|[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(?:/[0-9]+)?)$|'
    r'^Interface type: (?:Kernel|Userspace|N/A)$|'
    r'^Wireguard port: (?:N/A|[0-9]+)$|'
    r'^Quantum resistance: (?:false|true(?: \(permissive\))?)$|'
    r'^Lazy connection: (?:false|true)$|'
    r'^SSH Server: (?:Disabled|Enabled(?: \([0-9]+ active sessions?\))?)$|'
    rf'^Networks: (?=.{{1,4096}}$)(?:-|{_NETWORK_ROUTE}(?:, {_NETWORK_ROUTE})*)$|'
    r'^Session expires: [0-9T:Z+.-]+ \(in [^\r\n]+\)$|'
    r'^Peers count: [0-9]+/[0-9]+ Connected$'
)

def _status_networks(line: str) -> bool:
    """Validate candidate route domains with builtin Unicode identifier rules."""
    value = line[len('Networks: '):]
    if value == '-':
        return True
    for route in value.split(', '):
        if '/' in route:  # The bounded route regex already checked CIDR shape.
            continue
        for label in route.removeprefix('*.').split('.'):
            if (not label or not (label[0].isalnum() or label[0] == '_')
                    or label[-1] == '-'
                    or not ('_' + label.replace('-', '_')).isidentifier()):
                return False
    return True

_RELAY_DETAIL = re.compile(
    r'^  \[[^\]\r\n]+\] is (?:Available(?: via [^\r\n]+)?|'
    r'Unavailable(?:, reason: [^\r\n]+)?|Checking\.\.\.)$'
)
_NAMESERVER_DETAIL = re.compile(
    r'^  \[[^\]\r\n]+\] for \[[^\]\r\n]+\] is '
    r'(?:Available|Unavailable)(?:, reason: [^\r\n]+)?$'
)
_EVENT_HEADER = re.compile(r'^  \[[A-Za-z0-9_-]+\] [A-Za-z0-9_-]+ \([A-Za-z0-9_-]+\)$')
_PACKAGE_VERSION = re.compile(r'^([0-9]+\.[0-9]+\.[0-9]+)-r([0-9]+)$')

def _status_ipv6(value: str) -> bool:
    """Validate the renderer's bare IPv6 or IPv6/prefix without extra stdlib."""
    if len(value) > 43 or value.count('/') > 1:
        return False
    address, separator, prefix = value.partition('/')
    if separator and (re.fullmatch(r'[0-9]{1,3}', prefix) is None or int(prefix) > 128):
        return False
    if '::' in address:
        if address.count('::') != 1:
            return False
        left, right = address.split('::')
        groups = (left.split(':') if left else []) + (right.split(':') if right else [])
        if len(groups) >= 8:
            return False
    else:
        groups = address.split(':')
        if len(groups) != 8:
            return False
    return all(re.fullmatch(r'[0-9a-fA-F]{1,4}', group) is not None for group in groups)


def _status_lines(status, code):
    # Complete LF records, with at most one optional CR immediately before LF.
    category = ParserRejection.RECORD_CONTROL if code == 'status-transport-invalid' else None
    if not status.endswith('\n'):
        raise GuestFailure(code, category)
    lines = []
    for raw in status.split('\n')[:-1]:
        line = raw[:-1] if raw.endswith('\r') else raw
        if any(not c.isprintable() and c != '\t' for c in line):
            raise GuestFailure(code, category)
        lines.append(line)
    return lines


def parse_versions(status: str) -> tuple[str, str]:
    """Require one exact measured daemon and CLI version, independently."""
    found = {}
    for line in _status_lines(status, 'status-versions-invalid'):
        if re.match(r'^\s*(?:Daemon version|CLI version):', line):
            match = _VERSION.fullmatch(line)
            if match is None or match[1] in found:
                raise GuestFailure('status-versions-invalid')
            found[match[1]] = match[2]
    if set(found) != {'Daemon version', 'CLI version'}:
        raise GuestFailure('status-versions-invalid')
    return found['Daemon version'], found['CLI version']


def target_state(status: str, peer_ip: str) -> str | None:
    """Parse all peer records strictly; return exact target state or None if absent."""
    if not re.fullmatch(r'100\.[0-9]+\.[0-9]+\.[0-9]+', peer_ip):
        raise GuestFailure('status-transport-invalid')
    def reject(category: ParserRejection, line: str | None = None,
               boundary: OutsideSection | None = None,
               ssh_rejection: SSHRejection | None = None,
               ssh_line_class: SSHLineClass | None = None):
        raise GuestFailure('status-transport-invalid', category,
                           outside_field_label(line) if category is ParserRejection.OUTSIDE_FIELD and line is not None else None,
                           boundary, ssh_rejection, ssh_line_class)

    management = signal = False
    peers = False
    peer_section_seen = False
    events_seen = False
    section = None
    event_phase = None
    ssh_session = False
    outer_ips = set()
    current = None
    matches = []

    def finish():
        if current is not None and current['ip'] == peer_ip:
            matches.append(current)

    for line in _status_lines(status, 'status-transport-invalid'):
        if re.match(r'^\s*Management\s*:', line):
            if peers or management or re.fullmatch(r'Management: Connected(?: to \S.*)?', line) is None:
                reject(ParserRejection.CONTROL_PLANE)
            management = True
            continue
        if re.match(r'^\s*Signal\s*:', line):
            if peers or signal or re.fullmatch(r'Signal: Connected(?: to \S.*)?', line) is None:
                reject(ParserRejection.CONTROL_PLANE)
            signal = True
            continue
        if line.startswith('Peers detail:'):
            if peer_section_seen or line != 'Peers detail:':
                reject(ParserRejection.PEER_HEADER_METADATA)
            peer_section_seen = True
            peers = True
            continue
        if peers and re.match(r'^\s*(?:Events:|OS:|Daemon version:)', line):
            finish()
            peers = False
            current = None
        if not peers:
            if line.startswith('Events:'):
                if events_seen or line not in ('Events:', 'Events: No events recorded'):
                    reject(ParserRejection.OUTSIDE_SECTION, boundary=(
                        OutsideSection.UNKNOWN if events_seen else OutsideSection.HEADING))
                events_seen = True
                section = 'events' if line == 'Events:' else None
                event_phase = 'entry' if section else None
                continue
            if section == 'events':
                if line.startswith('OS:'):
                    if event_phase not in ('time', 'metadata'):
                        reject(ParserRejection.OUTSIDE_SECTION, boundary=OutsideSection.EVENTS)
                    section = None
                elif _EVENT_HEADER.fullmatch(line) and event_phase in ('entry', 'time', 'metadata'):
                    event_phase = 'message'
                    continue
                elif line.startswith('    Message: ') and event_phase == 'message':
                    event_phase = 'time-required'
                    continue
                elif line.startswith('    Time: ') and event_phase == 'time-required' and line != '    Time: ':
                    event_phase = 'time'
                    continue
                elif line.startswith('    Metadata: ') and event_phase == 'time' and line != '    Metadata: ':
                    event_phase = 'metadata'
                    continue
                else:
                    reject(ParserRejection.OUTSIDE_SECTION, boundary=OutsideSection.EVENTS)
            if section in ('relays', 'nameservers', 'ssh'):
                previous_section = OutsideSection(section)
                detail_section = True
                if section == 'relays' and _RELAY_DETAIL.fullmatch(line):
                    continue
                if section == 'nameservers' and _NAMESERVER_DETAIL.fullmatch(line):
                    continue
                if section == 'ssh':
                    if re.fullmatch(r'  \[[^\]\r\n]+\] .+', line):
                        ssh_session = True
                        continue
                    if ssh_session and re.fullmatch(r'    [^\r\n]+', line):
                        continue
                section = None
            else:
                previous_section = OutsideSection.UNKNOWN
                detail_section = False
            for label in ('NetBird IP', 'NetBird IPv6'):
                if line.startswith(label + ': '):
                    if label in outer_ips:
                        reject(ParserRejection.OUTSIDE_FIELD, line)
                    outer_ips.add(label)
            if line.startswith('NetBird IPv6: '):
                if not _status_ipv6(line[len('NetBird IPv6: '):]):
                    reject(ParserRejection.OUTSIDE_FIELD, line)
                if detail_section:
                    reject(ParserRejection.OUTSIDE_SECTION, boundary=previous_section)
                continue
            if line and (_STATUS_OUTSIDE_PEERS.fullmatch(line) is None or
                         (line.startswith('Networks: ') and not _status_networks(line))):
                known_field = outside_field_label(line) is not OutsideFieldLabel.UNKNOWN
                heading = line.startswith(('Relays:', 'Nameservers:', 'SSH Server:', 'Events:'))
                category = (ParserRejection.OUTSIDE_SECTION if
                            section is not None or heading or (detail_section and not known_field) else
                            ParserRejection.OUTSIDE_FIELD)
                boundary = (previous_section if detail_section else
                            OutsideSection.EVENTS if section == 'events' else
                            OutsideSection.HEADING if heading else OutsideSection.UNKNOWN)
                ssh_shape = None
                if category is ParserRejection.OUTSIDE_SECTION and boundary is OutsideSection.SSH:
                    # A different indent may be a malformed SSH detail, not a
                    # top-level transition. Leave only the SSH section marker.
                    ssh_shape = (SSHRejection.ENTRY_SHAPE if line.startswith('  [') else
                                 SSHRejection.CONTINUATION_SHAPE if line.startswith('    ') else
                                 None if line[0].isspace() else SSHRejection.TRANSITION_UNKNOWN)
                reject(category, line, boundary if category is ParserRejection.OUTSIDE_SECTION else None,
                       ssh_shape, ssh_transition_line_class(line) if ssh_shape is SSHRejection.TRANSITION_UNKNOWN else None)
            if line.startswith('Relays: '):
                section = 'relays'
            elif line.startswith('Nameservers: '):
                section = 'nameservers'
            elif line.startswith('SSH Server: '):
                section = 'ssh'
                ssh_session = False
            continue
        item = line.strip()
        if _PEER.fullmatch(item):
            finish()
            current = {'ip': None, 'state': None, 'transport': None, 'seen': set()}
            continue
        if current is None:
            if item:
                reject(ParserRejection.PEER_HEADER_METADATA)
            continue
        if item.startswith('NetBird IP:'):
            ip = _IP.fullmatch(item)
            if 'ip' in current['seen']:
                reject(ParserRejection.PEER_FIELD)
            current['seen'].add('ip')
            if ip is None:
                reject(ParserRejection.PEER_FIELD)
            current['ip'] = ip[1]
        elif item.startswith('Status:'):
            if 'state' in current['seen']:
                reject(ParserRejection.PEER_FIELD)
            current['seen'].add('state')
            value = re.fullmatch(r'Status: (Connected(?: -- detail --)?|Idle)', item)
            if value is None:
                reject(ParserRejection.PEER_FIELD)
            current['state'] = value[1].split(' ', 1)[0]
        elif item.startswith('Connection type:'):
            if 'transport' in current['seen']:
                reject(ParserRejection.PEER_FIELD)
            current['seen'].add('transport')
            value = re.fullmatch(r'Connection type: (P2P|Relayed|-)', item)
            if value is None:
                reject(ParserRejection.PEER_FIELD)
            current['transport'] = value[1]
        elif item and item != '-- detail --' and not _PEER_METADATA.fullmatch(item):
            reject(ParserRejection.PEER_HEADER_METADATA)
    if peers:
        finish()
    if not management or not signal or len(matches) > 1:
        reject(ParserRejection.CONTROL_PLANE if not management or not signal else ParserRejection.TARGET_STATE)
    if not matches:
        return None
    target = matches[0]
    if target['state'] == 'Idle' and target['transport'] == '-':
        return 'Idle'
    if target['state'] == 'Connected' and target['transport'] in ('P2P', 'Relayed'):
        return target['transport']
    reject(ParserRejection.TARGET_STATE)


def target_idle(status: str, peer_ip: str) -> bool:
    """Recognize only a strictly parsed Idle target, never a proof transport."""
    return target_state(status, peer_ip) == 'Idle'


def target_transport(status: str, peer_ip: str) -> str:
    """Measure the one connected target peer, with both control links up."""
    state = target_state(status, peer_ip)
    if state not in ('P2P', 'Relayed'):
        raise GuestFailure('status-transport-invalid')
    return state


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
