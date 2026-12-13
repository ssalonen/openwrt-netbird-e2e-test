"""One fresh overlay nonce proof, bound to one target peer and transport.

The external runner owns guest I/O. Only fixed GuestFailure codes cross this
boundary; warm-up data is never proof and no proof marker is emitted here.
"""

import re
import sys
from enum import Enum
from typing import Protocol

from guest_checks import GuestFailure, OutsideFieldLabel, OutsideSection, ParserRejection, SSHRejection, SSHLineClass, target_state


class Transport(str, Enum):
    P2P = 'P2P'
    Relayed = 'Relayed'


class GuestRunner(Protocol):
    def status(self) -> str: ...
    def fetch(self, path: str) -> str: ...
    def sleep(self, seconds: int) -> None: ...


_WARMUP_PATH = '/warmup-nonce'
_PROOF_PATH = re.compile(r'/(?:[a-z0-9-]+)(?:/[a-z0-9-]+)*')
_DIAGNOSTICS = frozenset((
    'pre-initial-idle', 'pre-target-idle', 'pre-target-mismatch',
    'pre-target-missing', 'pre-parser-rejected', 'pre-status-read-failed',
    'post-target-idle', 'post-target-mismatch', 'post-target-missing',
    'post-parser-rejected', 'post-status-read-failed',
))


def _transport_failure(reason: str, category: ParserRejection | None = None,
                       outside_label: OutsideFieldLabel | None = None,
                       outside_section: OutsideSection | None = None,
                       ssh_rejection: SSHRejection | None = None,
                       ssh_line_class: SSHLineClass | None = None) -> None:
    if reason not in _DIAGNOSTICS:
        raise ValueError('invalid-transport-diagnostic')
    print('E2E-TRANSPORT-DIAG: ' + reason, file=sys.stderr, flush=True)
    if reason in ('pre-parser-rejected', 'post-parser-rejected') and isinstance(category, ParserRejection):
        phase = reason.split('-', 1)[0]
        print('E2E-PARSER-CATEGORY: ' + phase + '-' + category.value,
              file=sys.stderr, flush=True)
        if category is ParserRejection.OUTSIDE_FIELD and isinstance(outside_label, OutsideFieldLabel):
            print('E2E-OUTSIDE-LABEL: ' + phase + '-' + outside_label.value,
                  file=sys.stderr, flush=True)
        if category is ParserRejection.OUTSIDE_SECTION and isinstance(outside_section, OutsideSection):
            print('E2E-OUTSIDE-SECTION: ' + phase + '-' + outside_section.value,
                  file=sys.stderr, flush=True)
            if outside_section is OutsideSection.SSH and isinstance(ssh_rejection, SSHRejection):
                print('E2E-SSH-REJECTION: ' + phase + '-' + ssh_rejection.value,
                      file=sys.stderr, flush=True)
                if ssh_rejection is SSHRejection.TRANSITION_UNKNOWN and isinstance(ssh_line_class, SSHLineClass):
                    print('E2E-SSH-LINE-CLASS: ' + phase + '-' + ssh_line_class.value,
                          file=sys.stderr, flush=True)
    raise GuestFailure('status-transport-invalid')


def _observation(status: str | None, peer_ip: str) -> tuple[
        str, ParserRejection | None, OutsideFieldLabel | None, OutsideSection | None, SSHRejection | None, SSHLineClass | None]:
    if not isinstance(status, str):
        return 'status-read-failed', None, None, None, None, None
    try:
        state = target_state(status, peer_ip)
    except GuestFailure as error:
        return 'parser-rejected', error.category, error.outside_label, error.outside_section, error.ssh_rejection, error.ssh_line_class
    return {'Idle': 'target-idle', 'P2P': 'P2P',
            'Relayed': 'Relayed', None: 'target-missing'}[state], None, None, None, None, None


def _status(runner: GuestRunner) -> str | None:
    try:
        return runner.status()
    except Exception:
        return None  # External diagnostics must not be chained into GuestFailure.


def _fetch(runner: GuestRunner, path: str) -> str | None:
    try:
        return runner.fetch(path)
    except Exception:
        return None


def _sleep(runner: GuestRunner) -> bool:
    try:
        runner.sleep(1)
        return True
    except Exception:
        return False


def prove_nonce(runner: GuestRunner, *, peer_ip: str, path: str, expected: str,
                transport: Transport, attempts: int = 30) -> None:
    """Require strict target transport directly around the exact fresh fetch."""
    if (not isinstance(path, str) or _PROOF_PATH.fullmatch(path) is None
            or path == _WARMUP_PATH or not isinstance(expected, str) or not expected):
        raise GuestFailure('payload-invalid')
    if (not isinstance(peer_ip, str)
            or re.fullmatch(r'100\.[0-9]+\.[0-9]+\.[0-9]+', peer_ip) is None):
        raise GuestFailure('status-transport-invalid')
    if (not isinstance(transport, Transport) or not isinstance(attempts, int)
            or not 1 <= attempts <= 30):
        raise GuestFailure('status-transport-invalid')

    initially_idle = False
    actual = 'target-missing'
    category = None
    outside_label = None
    outside_section = None
    ssh_rejection = None
    ssh_line_class = None
    for index in range(attempts):
        before = _status(runner)
        actual, category, outside_label, outside_section, ssh_rejection, ssh_line_class = _observation(before, peer_ip)
        if actual == 'status-read-failed':
            _transport_failure('pre-status-read-failed')
        if actual == transport.value:
            break
        if index == 0 and actual == 'target-idle':
            initially_idle = True
            _fetch(runner, _WARMUP_PATH)  # Best effort; discard even matching payload.
        elif index + 1 < attempts and not _sleep(runner):
            _transport_failure('pre-' + (actual if actual in ('parser-rejected', 'target-missing', 'target-idle')
                                         else 'target-mismatch'), category, outside_label, outside_section, ssh_rejection, ssh_line_class)
    else:
        _transport_failure('pre-' + ('initial-idle' if initially_idle and actual == 'target-idle' else
                                   actual if actual in ('parser-rejected', 'target-missing', 'target-idle')
                                   else 'target-mismatch'), category, outside_label, outside_section, ssh_rejection, ssh_line_class)

    payload = _fetch(runner, path)
    if payload is None:
        raise GuestFailure('payload-invalid')
    # No sleep/warm-up/other observation between proof fetch and post-status.
    after = _status(runner)
    actual, category, outside_label, outside_section, ssh_rejection, ssh_line_class = _observation(after, peer_ip)
    if actual != transport.value:
        _transport_failure('post-' + (actual if actual in ('status-read-failed', 'parser-rejected',
                                                           'target-missing', 'target-idle')
                                      else 'target-mismatch'), category, outside_label, outside_section, ssh_rejection, ssh_line_class)
    if payload != expected:
        raise GuestFailure('payload-invalid')
