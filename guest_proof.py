"""Private JSON status nonce proof bound to exact target, transport and phase version."""
import re
import sys
from enum import Enum
from typing import Protocol

from guest_checks import GuestFailure
from guest_status_json import decode_status_json, peer_state


class Transport(str, Enum):
    P2P = 'P2P'
    Relayed = 'Relayed'


class FetchClass(str, Enum):
    EXECUTABLE_MISSING = 'executable-missing'
    PYTHON_DEADLINE = 'python-deadline'
    WRAPPER_DEADLINE_POSSIBLE = 'wrapper-deadline-possible'
    WRAPPER_FAILURE_POSSIBLE = 'wrapper-failure-possible'
    CHILD_UNINVOKABLE_POSSIBLE = 'child-uninvokable-possible'
    CHILD_MISSING_POSSIBLE = 'child-missing-possible'
    FETCH_GENERIC_POSSIBLE = 'fetch-generic-possible'
    FETCH_CONNECT_OR_TIMEOUT_POSSIBLE = 'fetch-connect-or-timeout-possible'
    FETCH_HTTP_RESPONSE_POSSIBLE = 'fetch-http-response-possible'
    OTHER_COMMAND_NONZERO = 'other-command-nonzero'
    DECODE_OR_OTHER = 'decode-or-other'
    RUNNER_UNAVAILABLE = 'runner-unavailable'


class FetchUnavailable(Exception):
    """Only a fixed outcome crosses the external command boundary."""
    def __init__(self, fetch_class: FetchClass):
        self.fetch_class = fetch_class
        super().__init__(fetch_class.value)


class GuestRunner(Protocol):
    def status(self) -> bytes: ...
    def fetch(self, path: str) -> str: ...
    def sleep(self, seconds: int) -> None: ...


_WARMUP_PATH = '/warmup-nonce'
_PROOF_PATH = re.compile(r'/(?:[a-z0-9-]+)(?:/[a-z0-9-]+)*')
_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')
_PEER_IP = re.compile(r'100\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)')


def _failure(reason):
    # Closed, phase-paired reasons already accepted by guest/host filters.
    print('E2E-TRANSPORT-DIAG: ' + reason, file=sys.stderr, flush=True)
    raise GuestFailure('status-transport-invalid')


def _observation(runner, peer_ip, expected_version, phase):
    raw = None
    try:
        raw = runner.status()
    except Exception:
        pass
    if raw is None:
        _failure(phase + '-status-read-failed')
    evidence = None
    state = None
    invalid = False
    try:
        evidence = decode_status_json(raw)
        state = peer_state(evidence, peer_ip)
    except GuestFailure:
        invalid = True
    if (invalid or evidence is None or evidence.cli_version != expected_version or
            evidence.daemon_version != expected_version):
        _failure(phase + '-parser-rejected')
    return state


def _fetch(runner, path):
    fetch_class = None
    payload = None
    try:
        payload = runner.fetch(path)
    except FetchUnavailable as failure:
        fetch_class = failure.fetch_class if type(failure.fetch_class) is FetchClass else FetchClass.RUNNER_UNAVAILABLE
    except Exception:
        fetch_class = FetchClass.RUNNER_UNAVAILABLE
    if fetch_class is not None or payload is None:
        return None, fetch_class or FetchClass.RUNNER_UNAVAILABLE
    return payload, None


def prove_nonce(runner: GuestRunner, *, peer_ip: str, path: str, expected: str,
                transport: Transport, expected_version: str, attempts: int = 30) -> None:
    """Fetch a fresh nonce only between two version-bound target observations."""
    if (not isinstance(path, str) or _PROOF_PATH.fullmatch(path) is None
            or path == _WARMUP_PATH or not isinstance(expected, str) or not expected):
        raise GuestFailure('payload-invalid')
    if (not isinstance(peer_ip, str) or _PEER_IP.fullmatch(peer_ip) is None
            or any(int(part) > 255 for part in peer_ip.split('.'))
            or not isinstance(expected_version, str)
            or _VERSION.fullmatch(expected_version) is None
            or not isinstance(transport, Transport) or type(attempts) is not int
            or not 1 <= attempts <= 30):
        raise GuestFailure('status-transport-invalid')

    initially_idle = False
    warmed = False
    fetches = 0
    state = None
    for index in range(attempts):
        state = _observation(runner, peer_ip, expected_version, 'pre')
        if state == transport.value:
            # This pre observation directly precedes this fetch, including retries.
            payload, fetch_class = _fetch(runner, path)
            fetches += 1
            if payload is not None:
                # No sleep, I/O or warm-up between completed fetch and post observation.
                post = _observation(runner, peer_ip, expected_version, 'post')
                if post != transport.value:
                    _failure('post-' + ('target-idle' if post == 'Idle' else
                                        'target-missing' if post is None else 'target-mismatch'))
                if payload != expected:
                    print('E2E-PAYLOAD-DIAG: nonce-mismatch', file=sys.stderr, flush=True)
                    raise GuestFailure('payload-invalid')
                return
            if (fetch_class is not FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE
                    or fetches == 3 or index + 1 == attempts):
                print('E2E-PAYLOAD-DIAG: fetch-unavailable', file=sys.stderr, flush=True)
                assert fetch_class is not None
                print('E2E-PAYLOAD-FETCH-CLASS: ' + fetch_class.value, file=sys.stderr, flush=True)
                raise GuestFailure('payload-invalid')
            # Only the source-supported possible network failure may retry.
            sleep_failed = False
            try:
                runner.sleep(1)
            except Exception:
                sleep_failed = True
            if sleep_failed:
                _failure('pre-retry-sleep-failed')
            continue
        if state == 'Idle' and not warmed:
            initially_idle = index == 0
            warmed = True
            _fetch(runner, _WARMUP_PATH)  # Best effort; response is never evidence.
        if index + 1 < attempts:
            sleep_failed = False
            try:
                runner.sleep(1)
            except Exception:
                sleep_failed = True
            if sleep_failed:
                _failure('pre-' + ('target-idle' if state == 'Idle' else
                                   'target-missing' if state is None else 'target-mismatch'))
    else:
        _failure('pre-' + ('initial-idle' if initially_idle and state == 'Idle' else
                           'target-idle' if state == 'Idle' else
                           'target-missing' if state is None else 'target-mismatch'))
