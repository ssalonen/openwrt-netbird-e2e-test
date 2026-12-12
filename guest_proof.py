"""One fresh overlay nonce proof, bound to one target peer and transport.

The external runner owns guest I/O. Only fixed GuestFailure codes cross this
boundary; warm-up data is never proof and no proof marker is emitted here.
"""

import re
from enum import Enum
from typing import Protocol

from guest_checks import GuestFailure, target_transport


class Transport(str, Enum):
    P2P = 'P2P'
    Relayed = 'Relayed'


class GuestRunner(Protocol):
    def status(self) -> str: ...
    def fetch(self, path: str) -> str: ...
    def sleep(self, seconds: int) -> None: ...


_WARMUP_PATH = '/warmup-nonce'
_IDLE_LINE = re.compile(r'(?m)^([ \t]*Connection type: )Idle(\r?)$')


def _target_idle(status: str, peer_ip: str) -> bool:
    """Use the strict parser even to identify Idle; never trust a loose substring."""
    substituted = _IDLE_LINE.sub(r'\g<1>P2P\2', status)
    if substituted == status:
        return False
    try:
        return target_transport(substituted, peer_ip) == 'P2P'
    except GuestFailure:
        return False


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
    if (not isinstance(path, str) or not path.startswith('/') or path == _WARMUP_PATH
            or not isinstance(expected, str) or not expected):
        raise GuestFailure('payload-invalid')
    if not isinstance(transport, Transport) or not isinstance(attempts, int) or attempts < 1:
        raise GuestFailure('status-transport-invalid')

    warmed = False
    for index in range(attempts):
        before = _status(runner)
        if not isinstance(before, str):
            raise GuestFailure('status-transport-invalid')
        try:
            actual = target_transport(before, peer_ip)
        except GuestFailure:
            actual = None
        if actual == transport.value:
            break
        if not warmed and actual is None and _target_idle(before, peer_ip):
            warmed = True
            _fetch(runner, _WARMUP_PATH)  # Best effort; discard even matching payload.
        elif index + 1 < attempts and not _sleep(runner):
            raise GuestFailure('status-transport-invalid')
    else:
        raise GuestFailure('status-transport-invalid')

    payload = _fetch(runner, path)
    if payload is None:
        raise GuestFailure('payload-invalid')
    # No sleep/warm-up/other observation between proof fetch and post-status.
    after = _status(runner)
    if not isinstance(after, str):
        raise GuestFailure('status-transport-invalid')
    try:
        matching = target_transport(after, peer_ip) == transport.value
    except GuestFailure:
        matching = False
    if not matching:
        raise GuestFailure('status-transport-invalid')
    if payload != expected:
        raise GuestFailure('payload-invalid')
