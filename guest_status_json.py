"""Private, bounded JSON status projection for tagged NetBird v0.82/v0.84.

Only synthetic, fixed-code failures leave this module; raw daemon JSON is never
retained in evidence or exception objects. No legacy text-status fallback.
"""

import json
import re
from dataclasses import dataclass
from enum import Enum

from guest_checks import GuestFailure

_MAX_BYTES = 256 * 1024
_MAX_DEPTH = 32  # Root object has depth 1; each nested container adds one.
_MAX_KEYS = 128
_MAX_ARRAY = 256
_MAX_PEERS = 64
_MAX_KEY_CHARS = 256
_MAX_STRING_CHARS = 8192
_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')

class JSONRejection(Enum):
    ENVELOPE_OR_BOUNDS = 'envelope-or-bounds'
    VERSION_FIELD = 'version-field'
    ROOT_IP = 'root-ip'
    CONTROL_FIELD_OR_STATE = 'control-field-or-state'
    PEER_FIELD_OR_STATE = 'peer-field-or-state'

class ControlSubcategory(Enum):
    DAEMON_STATE_IDLE = 'daemon-state-idle'
    DAEMON_STATE_CONNECTING = 'daemon-state-connecting'
    DAEMON_STATE_NEEDS_LOGIN = 'daemon-state-needs-login'
    DAEMON_STATE_LOGIN_FAILED = 'daemon-state-login-failed'
    DAEMON_STATE_SESSION_EXPIRED = 'daemon-state-session-expired'
    DAEMON_STATE_UNKNOWN = 'daemon-state-unknown'
    DAEMON_STATE_SHAPE = 'daemon-state-shape'
    LINK_NOT_CONNECTED = 'link-not-connected'
    LINK_SHAPE = 'link-shape'

_NONCONNECTED_DAEMON_STATES = {
    'Idle': ControlSubcategory.DAEMON_STATE_IDLE,
    'Connecting': ControlSubcategory.DAEMON_STATE_CONNECTING,
    'NeedsLogin': ControlSubcategory.DAEMON_STATE_NEEDS_LOGIN,
    'LoginFailed': ControlSubcategory.DAEMON_STATE_LOGIN_FAILED,
    'SessionExpired': ControlSubcategory.DAEMON_STATE_SESSION_EXPIRED,
}

class StatusSchemaFailure(GuestFailure):
    """Fixed code and source-owned location only; no status or exception context."""
    def __init__(self, location: JSONRejection, control_subcategory: ControlSubcategory | None = None):
        if (not isinstance(location, JSONRejection)
                or control_subcategory is not None and
                (location is not JSONRejection.CONTROL_FIELD_OR_STATE
                 or not isinstance(control_subcategory, ControlSubcategory))):
            raise ValueError('invalid-json-rejection')
        super().__init__('status-transport-invalid')
        self.json_rejection = location
        self.control_subcategory = control_subcategory

class _LocationError(Exception):
    def __init__(self, location: JSONRejection, control_subcategory: ControlSubcategory | None = None):
        self.location = location
        self.control_subcategory = control_subcategory


@dataclass(frozen=True)
class PeerEvidence:
    ip: str
    status: str
    connection_type: str
    public_key: str
    fqdn: str


@dataclass(frozen=True)
class StatusEvidence:
    daemon_version: str
    cli_version: str
    own_ip: str
    daemon_status: str
    management_connected: bool
    signal_connected: bool
    peers: tuple[PeerEvidence, ...]
    full_status: bool  # Always true here; reduced overviews never become evidence.


def _unique_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError()
        obj[key] = value
    return obj


def _bad_constant(_value):
    raise ValueError()


def _bounded(value):
    """Walk every decoded field, including untrusted non-proof extensions."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            if depth > _MAX_DEPTH:
                raise ValueError()
            if len(node) > _MAX_KEYS:
                raise ValueError()
            for key, child in node.items():
                if len(key) > _MAX_KEY_CHARS or any(0xd800 <= ord(c) <= 0xdfff for c in key):
                    raise ValueError()
                stack.append((child, depth + 1))
        elif isinstance(node, list):
            if depth > _MAX_DEPTH:
                raise ValueError()
            if len(node) > _MAX_ARRAY:
                raise ValueError()
            stack.extend((child, depth + 1) for child in node)
        elif isinstance(node, str):
            if len(node) > _MAX_STRING_CHARS or any(0xd800 <= ord(c) <= 0xdfff for c in node):
                raise ValueError()
        elif node is None or isinstance(node, bool):
            continue
        elif type(node) is int:
            if node.bit_length() > 64:
                raise ValueError()
        elif type(node) is float:
            if node != node or abs(node) > 1e18:
                raise ValueError()
        else:
            raise ValueError()


def _ipv4(value, *, cidr=False):
    if not isinstance(value, str):
        raise ValueError()
    address, separator, prefix = value.partition('/')
    if separator and (not cidr or not prefix.isascii() or not prefix.isdecimal()
                      or str(int(prefix)) != prefix or int(prefix) > 32):
        raise ValueError()
    parts = address.split('.')
    if (len(parts) != 4 or any(not part or not part.isascii() or not part.isdecimal()
                              or str(int(part)) != part or int(part) > 255 for part in parts)):
        raise ValueError()
    return address


def _field(obj, key, kind):
    if type(obj) is not dict or type(obj.get(key)) is not kind:
        raise ValueError()
    return obj[key]


def _optional(obj, key, kind):
    if key in obj and type(obj[key]) is not kind:
        raise ValueError()
    return obj.get(key)


def _peer(record):
    if type(record) is not dict:
        raise ValueError()
    ip = _ipv4(_field(record, 'netbirdIp', str))
    state = _field(record, 'status', str)
    transport = _field(record, 'connectionType', str)
    if (state, transport) not in (('Idle', '-'), ('Connecting', '-'),
                                  ('Connected', 'P2P'), ('Connected', 'Relayed')):
        raise ValueError()
    for field in ('fqdn', 'publicKey', 'netbirdIpv6', 'lastStatusUpdate',
                  'relayAddress', 'lastWireguardHandshake'):
        _optional(record, field, str)
    for field in ('transferReceived', 'transferSent', 'latency'):
        _optional(record, field, int)
    _optional(record, 'quantumResistance', bool)
    if 'networks' in record and record['networks'] is not None:
        if type(record['networks']) is not list or any(type(n) is not str for n in record['networks']):
            raise ValueError()
    for field in ('iceCandidateType', 'iceCandidateEndpoint'):
        if field in record:
            pair = _field(record, field, dict)
            _field(pair, 'local', str)
            _field(pair, 'remote', str)
    return PeerEvidence(ip, state, transport, record.get('publicKey', ''), record.get('fqdn', ''))


def _project(root, *, readiness=False):
    if type(root) is not dict:
        raise _LocationError(JSONRejection.ENVELOPE_OR_BOUNDS)
    try:
        cli = _field(root, 'cliVersion', str)
        daemon = _field(root, 'daemonVersion', str)
        if _VERSION.fullmatch(cli) is None or _VERSION.fullmatch(daemon) is None:
            raise ValueError()
    except ValueError:
        raise _LocationError(JSONRejection.VERSION_FIELD) from None
    try:
        state = _field(root, 'daemonStatus', str)
    except ValueError:
        raise _LocationError(JSONRejection.CONTROL_FIELD_OR_STATE,
                             ControlSubcategory.DAEMON_STATE_SHAPE) from None
    if state != 'Connected' and not (readiness and state == 'Connecting'):
        raise _LocationError(JSONRejection.CONTROL_FIELD_OR_STATE,
                             _NONCONNECTED_DAEMON_STATES.get(state, ControlSubcategory.DAEMON_STATE_UNKNOWN))
    try:
        ip = _field(root, 'netbirdIp', str)
        if readiness and state == 'Connecting' and ip == '':
            ssh = _field(root, 'sshServer', dict)
            _field(ssh, 'enabled', bool)
            _field(ssh, 'sessions', list)
            own_ip = ''
        else:
            own_ip = _ipv4(ip, cidr=True)
    except ValueError:
        raise _LocationError(JSONRejection.ROOT_IP) from None
    try:
        management = _field(_field(root, 'management', dict), 'connected', bool)
        signal = _field(_field(root, 'signal', dict), 'connected', bool)
    except ValueError:
        raise _LocationError(JSONRejection.CONTROL_FIELD_OR_STATE,
                             ControlSubcategory.LINK_SHAPE) from None
    if not readiness and (not management or not signal):
        raise _LocationError(JSONRejection.CONTROL_FIELD_OR_STATE,
                             ControlSubcategory.LINK_NOT_CONNECTED)
    try:
        return _project_peers(root, cli, daemon, state, own_ip, management, signal)
    except ValueError:
        raise _LocationError(JSONRejection.PEER_FIELD_OR_STATE) from None

def _project_peers(root, cli, daemon, state, own_ip, management, signal):
    peers = _field(root, 'peers', dict)
    total = _field(peers, 'total', int)
    connected = _field(peers, 'connected', int)
    if not 0 <= connected <= total <= _MAX_PEERS or 'details' not in peers:
        raise ValueError()
    details = peers['details']
    if details is None:
        if total or connected:
            raise ValueError()
        details = []
    if type(details) is not list or len(details) != total:
        raise ValueError()
    parsed = []
    addresses, keys, names = set(), set(), set()
    for item in details:
        entry = _peer(item)
        if (entry.ip in addresses or entry.public_key and entry.public_key in keys
                or entry.fqdn and entry.fqdn in names):
            raise ValueError()
        addresses.add(entry.ip)
        if entry.public_key:
            keys.add(entry.public_key)
        if entry.fqdn:
            names.add(entry.fqdn)
        parsed.append(entry)
    if sum(entry.status == 'Connected' for entry in parsed) != connected:
        raise ValueError()
    return StatusEvidence(daemon, cli, own_ip, state, management, signal, tuple(parsed), True)


def _decode(raw: bytes, *, readiness: bool) -> StatusEvidence:
    """Shared complete, bounded projection; readiness permits validated not-ready states."""
    result = None
    location = JSONRejection.ENVELOPE_OR_BOUNDS
    control_subcategory = None
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= _MAX_BYTES:
            raise ValueError()
        document = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_pairs,
                              parse_constant=_bad_constant)
        _bounded(document)
        result = _project(document, readiness=readiness)
    except _LocationError as error:
        location = error.location
        control_subcategory = error.control_subcategory
    except (ValueError, UnicodeError, TypeError, RecursionError, OverflowError):
        pass  # JSONDecodeError.doc can contain the complete private status.
    if result is None:
        raise StatusSchemaFailure(location, control_subcategory)
    return result


def decode_status_json(raw: bytes) -> StatusEvidence:
    """Strict proof projection; control links must be connected."""
    return _decode(raw, readiness=False)


def decode_readiness_json(raw: bytes) -> StatusEvidence:
    """Initial-version-only projection; false links/Connecting are never proof."""
    return _decode(raw, readiness=True)


def peer_state(evidence: StatusEvidence, peer_ip: str) -> str | None:
    """Return exact target transport, Idle warm-up, or no proof for absence/Connecting."""
    valid = False
    try:
        _ipv4(peer_ip)
        valid = isinstance(evidence, StatusEvidence) and evidence.full_status is True
    except (ValueError, TypeError, OverflowError):
        pass
    if not valid:
        raise GuestFailure('status-transport-invalid')
    matches = [peer for peer in evidence.peers if peer.ip == peer_ip]
    if len(matches) > 1:
        raise GuestFailure('status-transport-invalid')
    if not matches or matches[0].status == 'Connecting':
        return None
    peer = matches[0]
    if peer.status == 'Idle' and peer.connection_type == '-':
        return 'Idle'
    if peer.status == 'Connected' and peer.connection_type in ('P2P', 'Relayed'):
        return peer.connection_type
    raise GuestFailure('status-transport-invalid')
