"""Behavioral host scenario tests; external resource seams are simulated."""
import json
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast
from unittest.mock import patch

import unittest

from host_runtime import HostGateError, RunConfig, RunMode
from host_scenario import (SerialEvidence, await_baseline, await_client_prefix,
                           await_final, run_version_upgrade, migrate_server)

BASE = '0.82.0'
NEW = '0.84.0'
PREFIX = (b'E2E-BASELINE-VERSION: 0.82.0\nE2E-BASELINE-IP: 100.4.5.6\n'
          b'UPGRADE-BASELINE-P2P-PASS\nUPGRADE-BASELINE-READY\n'
          b'UPGRADE-IN-PLACE-PASS\nUPGRADE-IP-PASS\nUPGRADE-STATE-PASS\n'
          b'UPGRADE-KEYLESS-PASS\nUPGRADE-P2P-PASS\nP2P-OVERLAY-PASS\nUPGRADE-REBOOT-PASS\n'
          b'E2E-CLIENT-VERSION: 0.84.0\nUPGRADE-RELAY-PASS\nUPGRADE-CLIENT-PHASE-READY\n')
FINAL = (b'UPGRADE-SERVER-P2P-PASS\nUPGRADE-SERVER-RELAY-PASS\n'
         b'E2E-GUEST-VERSION: 0.84.0\nVERSION-UPGRADE-PASS\nRELAY-OVERLAY-PASS\n')

def test_baseline_payload_last_observed_stage_is_fixed_and_not_proof():
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    fail = b'FAIL: payload-invalid\n'
    stages = (b'baseline-package', b'baseline-service', b'baseline-enrollment',
              b'baseline-state', b'baseline-p2p')
    cases = [(b'', 'none-observed')]
    for stage in stages:
        cases.append((b'UPGRADE-STAGE: ' + stage + b'\n', stage.decode()))
    cases += [
        (b'UPGRADE-STAGE: baseline-package\nUPGRADE-STAGE: baseline-enrollment\n'
         b'UPGRADE-STAGE: baseline-state\nUPGRADE-STAGE: baseline-p2p\n', 'baseline-p2p'),
        (b'UPGRADE-STAGE: baseline-state\r\n', 'baseline-state'),
        (b'UPGRADE-STAGE: baseline-state\nUPGRADE-STAGE: baseline-state\n', 'none-observed'),
        (b'UPGRADE-STAGE: baseline-package\nUPGRADE-STAGE: baseline-state' + secret + b'\n', 'none-observed'),
        (b'UPGRADE-STAGE: baseline-package\nUPGRADE-STAGE: baseline-state\r\r\n', 'none-observed'),
        (b'UPGRADE-STAGE: baseline-package\nUPGRADE-STAGE: baseline-state\rX\n', 'none-observed'),
        (b'UPGRADE-STAGE: baseline-package\nUPGRADE-BASELINE-READY\n', 'none-observed'),
        (b'UPGRADE-STAGE: baseline-package\nFAIL: package-invalid\n'
         b'UPGRADE-STAGE: baseline-state\n', None),
        (b'UPGRADE-STAGE: baseline-package\nFAIL: unknown\n'
         b'UPGRADE-STAGE: baseline-state\n', 'no-diagnostic'),
        (b'UPGRADE-STAGE: baseline-state\nFAIL: payload-invalid\n'
         b'UPGRADE-STAGE: baseline-p2p\n', 'baseline-state'),
    ]
    for prior, expected in cases:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial'
            path.write_bytes(b'password=' + secret + b'\n' + prior + fail)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
                await_baseline(SerialEvidence(path), BASE, collector=lambda: 1, attempts=1)
            if expected is None:
                assert output.getvalue() == 'FAIL: package-invalid\n'
            elif expected == 'no-diagnostic':
                assert output.getvalue() == 'FAIL: payload-invalid\n'
            else:
                assert output.getvalue() == ('E2E-PAYLOAD-LAST-STAGE: ' + expected +
                                             '\nFAIL: payload-invalid\n')
            assert error.exception.reason == 'baseline_guest_failure'
            assert secret.decode() not in output.getvalue() + repr(error.exception)

def test_unterminated_payload_failure_never_creates_stage_diagnostic():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        path.write_bytes(b'UPGRADE-STAGE: baseline-state\nFAIL: payload-invalid')
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(path), BASE, collector=lambda: 1, attempts=1)
        assert output.getvalue() == ''
        assert error.exception.reason == 'baseline_collector_exit'

def test_payload_diagnostic_pairs_first_exact_terminal_and_precedes_stage_context():
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    fail = b'FAIL: payload-invalid'
    for reason in (b'fetch-unavailable', b'nonce-mismatch'):
        diag = b'E2E-PAYLOAD-DIAG: ' + reason
        valid = diag + b'\n' + fail + b'\n'
        for data, accepted in (
            (valid, True), (valid.replace(b'\n', b'\r\n'), True),
            (diag + b'\n', False), (valid[:-1], False),
            (valid.replace(diag, diag + b'\r\r'), False),
            (valid.replace(fail, fail + b'\r\r'), False),
            (valid.replace(diag, diag + secret), False),
            (diag + b'\nnoise\n' + fail + b'\n', False),
            (diag + b'\n' + valid, False),
            (b'FAIL: package-invalid\n' + valid, False),
            (diag + b'\nFAIL: status-transport-invalid\n', False),
        ):
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / 'serial'
                path.write_bytes(b'password=' + secret + b'\nUPGRADE-STAGE: baseline-p2p\n' + data)
                evidence = SerialEvidence(path)
                accepted = accepted and reason == b'nonce-mismatch'
                assert (evidence.payload_diagnostic_record() == diag.decode()) == accepted
                output = StringIO()
                with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                    await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                assert (diag.decode() + '\n' in output.getvalue()) == accepted
                if accepted:
                    assert output.getvalue() == (diag.decode() + '\nE2E-PAYLOAD-LAST-STAGE: baseline-p2p\n'
                                                 'FAIL: payload-invalid\n')
                assert secret.decode() not in output.getvalue()

def test_malformed_earlier_payload_prefix_blocks_nonce_pair_on_host():
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    nonce = b'E2E-PAYLOAD-DIAG: nonce-mismatch'
    for earlier in (b'E2E-PAYLOAD-DIAG: malformed-' + secret,
                    b'E2E-PAYLOAD-FETCH-CLASS: malformed-' + secret):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial'
            path.write_bytes(b'UPGRADE-STAGE: baseline-p2p\n' + earlier + b'\n' +
                             nonce + b'\nFAIL: payload-invalid\n')
            evidence = SerialEvidence(path)
            assert evidence.payload_diagnostic_record() is None
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert output.getvalue() == ('E2E-PAYLOAD-LAST-STAGE: baseline-p2p\n'
                                         'FAIL: payload-invalid\n')
            assert secret.decode() not in output.getvalue()


def test_fetch_class_first_failure_chain_precedes_synthesized_stage():
    parent = b'E2E-PAYLOAD-DIAG: fetch-unavailable'
    label = b'E2E-PAYLOAD-FETCH-CLASS: python-deadline'
    fail = b'FAIL: payload-invalid'
    valid = b'\n'.join((parent, label, fail)) + b'\n'
    for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                           (valid[:-1], False), (valid.replace(label, label + b'\r\r'), False),
                           (parent + b'\n' + valid, False), (label + b'\n' + valid, False),
                           (label + b'SYNTHETIC_SECRET_DO_NOT_LOG\n' + valid, False),
                           (valid.replace(label + b'\n', label + b'\nnoise\n'), False),
                           (b'FAIL: package-invalid\n' + valid, False)):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial'
            path.write_bytes(b'UPGRADE-STAGE: baseline-p2p\n' + data)
            evidence = SerialEvidence(path)
            assert (evidence.payload_fetch_class_record() == label.decode()) == accepted
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert (parent.decode() in output.getvalue()) == accepted
            assert (label.decode() in output.getvalue()) == accepted
            if accepted:
                assert output.getvalue() == (parent.decode() + '\n' + label.decode() +
                                             '\nE2E-PAYLOAD-LAST-STAGE: baseline-p2p\nFAIL: payload-invalid\n')

def test_host_and_standalone_accept_only_exact_fixed_fetch_classes():
    expected = ('executable-missing', 'python-deadline', 'decode-or-other',
                'runner-unavailable', 'wrapper-deadline-possible',
                'wrapper-failure-possible', 'child-uninvokable-possible',
                'child-missing-possible', 'fetch-generic-possible',
                'fetch-connect-or-timeout-possible', 'fetch-http-response-possible',
                'other-command-nonzero')
    import subprocess
    import sys
    from host_scenario import _payload_fetch_classes
    from guest_proof import FetchClass
    assert {member.value for member in FetchClass} == set(expected)
    assert _payload_fetch_classes() == {
        b'E2E-PAYLOAD-FETCH-CLASS: ' + value.encode() for value in expected}
    for kind in (*expected, 'fetch-command-nonzero', 'unknown',
                 'other-command-nonzero124'):
        label = 'E2E-PAYLOAD-FETCH-CLASS: ' + kind
        chain = ('E2E-PAYLOAD-DIAG: fetch-unavailable\n' + label +
                 '\nFAIL: payload-invalid\n').encode()
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial'
            path.write_bytes(b'UPGRADE-STAGE: baseline-p2p\n' + chain)
            host = SerialEvidence(path).payload_fetch_class_record()
            filtered = subprocess.run([sys.executable, str(Path(__file__).with_name('guest-failure.py')),
                                       str(path)], capture_output=True, text=True, check=True)
            accepted = kind in expected
            assert (host == label) == accepted
            assert (label in filtered.stdout.splitlines()) == accepted
            assert filtered.stderr == ''

def test_payload_stage_not_emitted_for_other_failure_or_host_phase():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        for gate, prior, failure, expected in (
            (await_baseline, b'UPGRADE-STAGE: baseline-state\n', b'FAIL: package-invalid\n', 'FAIL: package-invalid\n'),
            (await_client_prefix, PREFIX + b'UPGRADE-STAGE: baseline-state\n', b'FAIL: payload-invalid\n', 'FAIL: payload-invalid\n'),
            (await_final, PREFIX + b'UPGRADE-STAGE: baseline-p2p\n', b'FAIL: payload-invalid\n', 'FAIL: payload-invalid\n'),
        ):
            path.write_bytes(prior + failure)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                gate(SerialEvidence(path), BASE, *(() if gate is await_baseline else (NEW,)),
                     collector=lambda: 1, attempts=1, pause=lambda _: None)
            assert output.getvalue() == expected

def test_payload_diagnostic_remains_separate_from_nonbaseline_stage_context():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        for gate, prior in ((await_client_prefix, PREFIX), (await_final, PREFIX)):
            path.write_bytes(prior + b'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                             b'E2E-PAYLOAD-FETCH-CLASS: runner-unavailable\nFAIL: payload-invalid\n')
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                gate(SerialEvidence(path), BASE, NEW, collector=lambda: 1, attempts=1)
            assert output.getvalue() == ('E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                                         'E2E-PAYLOAD-FETCH-CLASS: runner-unavailable\n'
                                         'FAIL: payload-invalid\n')

def test_version_diagnostic_at_first_failure_only_never_weakens_phase_proof():
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    for reason in (b'read-failed', b'schema-rejected', b'version-mismatch', b'link-not-connected',
                   b'daemon-connecting'):
        diag = b'E2E-VERSION-DIAG: ' + reason
        fail = b'FAIL: status-versions-invalid'
        for data, accepted in (
            (diag + b'\n' + fail + b'\n', True),
            (diag + b'\r\n' + fail + b'\r\n', True),
            (diag + b'\n', False),
            (diag + b'\nnoise\n' + fail + b'\n', False),
            (diag + b'\nVERSION-UPGRADE-PASS\n' + fail + b'\n', False),
            (diag + b'\n' + diag + b'\n' + fail + b'\n', False),
            (b'FAIL: package-invalid\n' + diag + b'\n' + fail + b'\n', False),
            (diag + b'\nFAIL: status-transport-invalid\n', False),
            (diag + b'\n' + fail, False),
            (diag + b'\r\r\n' + fail + b'\n', False),
            (diag + b'\n' + fail + b'\r\r\n', False),
            (diag + secret + b'\n' + fail + b'\n', False),
        ):
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / 'console.log'
                path.write_bytes(b'private=' + secret + b'\n' + data)
                evidence = SerialEvidence(path)
                assert (evidence.version_diagnostic_record() == diag.decode()) == accepted
                err = StringIO()
                with redirect_stderr(err):
                    with unittest.TestCase().assertRaises(HostGateError):
                        await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                assert (diag.decode() in err.getvalue()) == accepted
                assert secret.decode() not in err.getvalue()
                with unittest.TestCase().assertRaises(HostGateError):
                    evidence.proof() if accepted else await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)

def test_json_category_requires_exact_adjacent_schema_chain():
    category = b'E2E-JSON-CATEGORY: peer-field-or-state'
    diag = b'E2E-VERSION-DIAG: schema-rejected'
    fail = b'FAIL: status-versions-invalid'
    valid = b'\n'.join((category, diag, fail)) + b'\n'
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                           (category + b'\n', False), (valid[:-1], False),
                           (valid.replace(category, category + b'\r\r'), False),
                           (valid.replace(diag, diag + b'\r\r'), False),
                           (valid.replace(fail, fail + b'\r\r'), False),
                           (valid.replace(category, category + secret), False),
                           (valid.replace(diag, b'E2E-VERSION-DIAG: read-failed'), False),
                           (category + b'\nnoise\n' + diag + b'\n' + fail + b'\n', False),
                           (category + b'\n' + category + b'\n' + diag + b'\n' + fail + b'\n', False),
                           (b'FAIL: package-invalid\n' + valid, False)):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / 'serial'
            path.write_bytes(b'private=' + secret + b'\n' + data)
            evidence = SerialEvidence(path)
            assert (evidence.json_category_record() == category.decode()) == accepted
            err = StringIO()
            with redirect_stderr(err):
                with unittest.TestCase().assertRaises(HostGateError):
                    await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert (category.decode() in err.getvalue()) == accepted
            assert secret.decode() not in err.getvalue()


def test_control_subcategory_requires_exact_four_record_chain():
    subtype = b'E2E-CONTROL-SUBCATEGORY: daemon-state-idle'
    category = b'E2E-JSON-CATEGORY: control-field-or-state'
    diag = b'E2E-VERSION-DIAG: schema-rejected'
    fail = b'FAIL: status-versions-invalid'
    valid = b'\n'.join((subtype, category, diag, fail)) + b'\n'
    secret = b'SYNTHETIC_SECRET_DO_NOT_LOG'
    invalid = (valid[:-1], valid.replace(subtype, subtype + b'\r\r'),
               valid.replace(category, category + b'\r\r'),
               valid.replace(diag, diag + b'\r\r'),
               valid.replace(fail, fail + b'\r\r'),
               valid.replace(subtype, subtype + secret),
               valid.replace(category, b'E2E-JSON-CATEGORY: peer-field-or-state'),
               valid.replace(diag, b'E2E-VERSION-DIAG: read-failed'),
               subtype + b'\n' + valid,
               subtype + secret + b'\n' + valid,
               subtype + b'\nnoise\n' + b'\n'.join((category, diag, fail)) + b'\n',
               b'\n'.join((category, diag, fail)) + b'\n',
               b'FAIL: package-invalid\n' + valid)
    from guest_status_json import ControlSubcategory
    for member in ControlSubcategory:
        candidate = b'E2E-CONTROL-SUBCATEGORY: ' + member.value.encode()
        for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                               *((item, False) for item in invalid)):
            data = data.replace(subtype, candidate)
            with TemporaryDirectory() as tmp:
                path = Path(tmp) / 'serial'
                path.write_bytes(b'private=' + secret + b'\n' + data)
                evidence = SerialEvidence(path)
                assert (evidence.control_subcategory_record() == candidate.decode()) == accepted
                assert (evidence.json_category_record() == category.decode()) == accepted
                err = StringIO()
                with redirect_stderr(err), unittest.TestCase().assertRaises(HostGateError):
                    await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                assert (candidate.decode() in err.getvalue()) == accepted
                assert secret.decode() not in err.getvalue()
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        path.write_bytes(valid.replace(subtype, b'E2E-CONTROL-SUBCATEGORY: daemon-state-not-connected'))
        assert SerialEvidence(path).control_subcategory_record() is None


def test_late_baseline_ip_cannot_release_guest_or_server():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        early = b'E2E-BASELINE-IP: 100.4.5.6\n'
        for data in (PREFIX.replace(early, b'') + early,
                     PREFIX.replace(early, b'').replace(b'UPGRADE-BASELINE-READY\n',
                                                       b'UPGRADE-BASELINE-READY\n' + early),
                     PREFIX.replace(early, b'').replace(b'UPGRADE-CLIENT-PHASE-READY\n',
                                                       b'UPGRADE-CLIENT-PHASE-READY\n' + early),
                     PREFIX.replace(early, b''), PREFIX + early):
            log.write_bytes(data)
            with unittest.TestCase().assertRaises(HostGateError):
                await_client_prefix(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError):
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: None, pause=lambda _: None)
                command.assert_not_called()
            assert not (c.state / 'config/continue-server-upgrade').exists()
        log.write_bytes(PREFIX.replace(early, b'').replace(b'UPGRADE-BASELINE-READY\n',
                                                   b'UPGRADE-BASELINE-READY\n' + early).split(
                                                       b'UPGRADE-IN-PLACE-PASS\n')[0])
        with unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, attempts=1, pause=lambda _: None)


def test_any_unterminated_tail_blocks_phase_gates_and_mutation():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        for tail in (b'FAIL: unknown', b'FAIL: status-transport-invalid', b'\x00', b'private material'):
            log.write_bytes(PREFIX + tail)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError):
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: None, pause=lambda _: None)
                command.assert_not_called()
            assert not (c.state / 'config/continue-server-upgrade').exists()
        log.write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0] + b'FAIL: unknown')
        with unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, attempts=1, pause=lambda _: None)
        log.write_bytes(PREFIX + FINAL + b'\x00')
        with unittest.TestCase().assertRaises(HostGateError):
            await_final(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)


def test_ready_with_unknown_failure_or_exited_collector_cannot_migrate():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        for extra, exit_code, reason in ((b'FAIL: unknown SYNTHETIC_SECRET\n', 1, 'client_collector_exit'),
                                         (b'FAIL: status-transport-invalid\n', 1, 'client_guest_failure'),
                                         (b'', 1, 'client_collector_exit')):
            log.write_bytes(PREFIX + extra)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: exit_code, pause=lambda _: None)
                assert error.exception.reason == reason
                assert 'SYNTHETIC_SECRET' not in repr(error.exception)
                command.assert_not_called()
        log.write_bytes(PREFIX + b'FAIL: unknown\n')
        with unittest.TestCase().assertRaises(HostGateError):
            await_client_prefix(SerialEvidence(log), BASE, NEW, collector=lambda: None,
                                attempts=1, pause=lambda _: None)
        log.write_bytes(PREFIX + FINAL)
        assert await_final(SerialEvidence(log), BASE, NEW, collector=lambda: 0,
                           attempts=1, pause=lambda _: None) == NEW


def test_serial_prefix_rejects_bad_records_before_migration():
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        for data in (PREFIX, PREFIX.replace(b'\n', b'\r\n'), b'E2E-MOUNT-OK\n' + PREFIX):
            log.write_bytes(data)
            assert await_client_prefix(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None) == '100.4.5.6'
        for data in (PREFIX.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\rX\n'),
                     PREFIX.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\x00\n'),
                     PREFIX.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\r\r\n'),
                     PREFIX.replace(b'UPGRADE-P2P-PASS\n', b''),
                     PREFIX + b'UPGRADE-CLIENT-PHASE-READY\n',
                     PREFIX.replace(b'UPGRADE-REBOOT-PASS\n', b''),
                     PREFIX[:-1]):
            log.write_bytes(data)
            with unittest.TestCase().assertRaises(HostGateError):
                await_client_prefix(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)
        log.write_bytes(PREFIX + FINAL)
        assert await_final(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None) == NEW
        log.write_bytes(PREFIX + FINAL[:-1])
        with unittest.TestCase().assertRaises(HostGateError):
            await_final(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)


def test_boot_launcher_fixed_failure_is_classified():
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(b'FAIL: guest could not mount NetBird E2E config share\n')
        with unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_guest_failure'


def test_guest_failure_diagnostic_is_exact_and_phase_classification_unchanged():
    # A missing fixed-code emission, substring matching, or guest context leak fails this test.
    cases = (
        (await_baseline, b'', 'baseline_guest_failure'),
        (await_client_prefix, PREFIX[:PREFIX.index(b'UPGRADE-IN-PLACE-PASS')], 'client_guest_failure'),
        (await_final, PREFIX + FINAL[:FINAL.index(b'RELAY-OVERLAY-PASS')], 'final_guest_failure'),
    )
    exact = b'FAIL: status-transport-invalid'
    for gate, prior, reason in cases:
        for marker, expected in (
            (exact + b'\n', exact.decode()), (exact + b'\r\n', exact.decode()),
            (exact + b' SYNTHETIC_SECRET\n', None),
            (b'SYNTHETIC_SECRET ' + exact + b'\n', None),
            (exact + b'\rSYNTHETIC_SECRET\n', None),
            (exact + b'\r\r\n', None), (exact + b'\nSYNTHETIC_SECRET\n', exact.decode()),
            (exact, None),
        ):
            with TemporaryDirectory() as tmp:
                log = Path(tmp) / 'console.log'
                log.write_bytes(prior + marker)
                evidence = SerialEvidence(log)
                assert evidence.fixed_failure_record() == expected
                output = StringIO()
                with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
                    gate(evidence, BASE, *(() if gate is await_baseline else (NEW,)),
                         collector=lambda: 1, attempts=1, pause=lambda _: None)
                assert error.exception.reason == (reason if expected else reason.split('_')[0] + '_collector_exit')
                assert error.exception.stage is None
                assert error.exception.__context__ is None
                assert output.getvalue() == (expected + '\n' if expected else '')
                assert 'SYNTHETIC_SECRET' not in repr(error.exception) + output.getvalue()

def test_final_guest_stage_uses_same_exact_paired_filter_as_excerpt():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for stage, prefix in ((b'UPGRADE-STAGE: server-p2p-proof', b''),
                          (b'UPGRADE-STAGE: server-relay-proof', b'UPGRADE-SERVER-P2P-PASS\n')):
        assert stage.decode() in module.STAGES
        for invalid in (b'', b'prefix' + stage + b'\n', stage + b'\r\r\n',
                        stage + b'\nprivate=SYNTHETIC_SECRET\n'):
            data = (prefix + (stage + b'\r\n' if not invalid else invalid)
                    + b'E2E-TRANSPORT-DIAG: pre-target-mismatch\n'
                    + b'FAIL: status-transport-invalid\n')
            with TemporaryDirectory() as tmp:
                log = Path(tmp) / 'log'
                log.write_bytes(data)
                evidence = SerialEvidence(log)
                output = StringIO()
                with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                    await_final(evidence, BASE, NEW, collector=lambda: 1, attempts=1)
                expected = stage.decode() + '\n' if not invalid else ''
                assert output.getvalue() == (expected +
                    'E2E-TRANSPORT-DIAG: pre-target-mismatch\nFAIL: status-transport-invalid\n')
                assert 'SYNTHETIC_SECRET' not in output.getvalue()

def test_transport_diagnostic_requires_complete_exact_lf_or_crlf_record():
    code = b'E2E-TRANSPORT-DIAG: pre-initial-idle'
    for ending, expected in ((b'\n', True), (b'\r\n', True), (b'', False),
                             (b' SYNTHETIC_SECRET\n', False),
                             (b'\rSYNTHETIC_SECRET\n', False),
                             (b'\r\r\n', False)):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            log.write_bytes(b'password=SYNTHETIC_SECRET\n' + code + ending +
                            (b'FAIL: status-transport-invalid\n' if ending else b''))
            evidence = SerialEvidence(log)
            assert evidence.transport_diagnostic_record() == (code.decode() if expected else None)
            if ending:
                output = StringIO()
                with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                    await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                assert output.getvalue() == ((code.decode() + '\n') if expected else '') + 'FAIL: status-transport-invalid\n'
                assert 'SYNTHETIC_SECRET' not in output.getvalue()

def test_transport_diagnostic_must_immediately_precede_matching_terminal_failure():
    code = b'E2E-TRANSPORT-DIAG: pre-initial-idle'
    transport_fail = b'FAIL: status-transport-invalid'
    cases = ((code + b'\n' + transport_fail + b'\n', code.decode(), transport_fail),
             (code + b'\r\n' + transport_fail + b'\r\n', code.decode(), transport_fail),
             (code + b'\nFAIL: package-invalid\n', None, b'FAIL: package-invalid'),
             (code + b'\nnot a failure\n' + transport_fail + b'\n', None, transport_fail),
             (code + b'\nFAIL: package-invalid\n' + transport_fail + b'\n', None, b'FAIL: package-invalid'),
             (b'FAIL: unknown\n' + code + b'\n' + transport_fail + b'\n', None, transport_fail),
             (transport_fail + b'\n' + code + b'\n', None, transport_fail))
    for data, expected, failure in cases:
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            log.write_bytes(data)
            evidence = SerialEvidence(log)
            assert evidence.transport_diagnostic_record() == expected
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert output.getvalue() == ((expected + '\n') if expected else '') + failure.decode() + '\n'

def test_parser_category_requires_exact_adjacent_phase_and_first_terminal_failure():
    pre = b'E2E-TRANSPORT-DIAG: pre-parser-rejected'
    post = b'E2E-TRANSPORT-DIAG: post-parser-rejected'
    category = b'E2E-PARSER-CATEGORY: pre-peer-field'
    fail = b'FAIL: status-transport-invalid'
    for data, expected in (
        (pre + b'\n' + category + b'\n' + fail + b'\n', True),
        (pre + b'\r\n' + category + b'\r\n' + fail + b'\r\n', True),
        (post + b'\n' + category + b'\n' + fail + b'\n', False),
        (category + b'\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\nFAIL: package-invalid\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\nnoise\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\n' + fail + b'\r\r\n', False),
        (pre + b'\n' + category + b'\r\r\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\x00\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\rX\n' + fail + b'\n', False),
        (pre + b'\n' + category + b' SECRET\n' + fail + b'\n', False),
        (pre + b'\nSECRET ' + category + b'\n' + fail + b'\n', False),
        (pre + b'\n' + category + b'\n' + fail, False),
    ):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
            evidence = SerialEvidence(log)
            assert evidence.parser_category_record() == (category.decode() if expected else None)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert (category.decode() + '\n' in output.getvalue()) == expected
            assert output.getvalue().count('E2E-PARSER-CATEGORY:') == int(expected)
            assert 'SYNTHETIC_SECRET' not in output.getvalue()

def test_post_parser_category_pairs_only_with_post_parser_diagnostic():
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(b'E2E-TRANSPORT-DIAG: post-parser-rejected\n'
                        b'E2E-PARSER-CATEGORY: post-outside-section\n'
                        b'FAIL: status-transport-invalid\n')
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        assert output.getvalue() == ('E2E-TRANSPORT-DIAG: post-parser-rejected\n'
                                     'E2E-PARSER-CATEGORY: post-outside-section\n'
                                     'FAIL: status-transport-invalid\n')

def test_outside_section_requires_exact_adjacent_matching_category_and_first_failure():
    pre = b'E2E-TRANSPORT-DIAG: pre-parser-rejected'
    category = b'E2E-PARSER-CATEGORY: pre-outside-section'
    section = b'E2E-OUTSIDE-SECTION: pre-events'
    fail = b'FAIL: status-transport-invalid'
    valid = b'\n'.join((pre, category, section, fail)) + b'\n'
    cases = ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
             (valid.replace(section, b'E2E-OUTSIDE-SECTION: post-events'), False),
             (valid.replace(pre, b'E2E-TRANSPORT-DIAG: post-parser-rejected'), False),
             (valid.replace(category, b'E2E-PARSER-CATEGORY: pre-outside-field'), False),
             (valid.replace(section, section + b' SYNTHETIC_SECRET'), False),
             (valid.replace(section, section + b'\r\r'), False),
             (valid.replace(section, section + b'\x00'), False),
             (valid.replace(section, section + b'\v'), False),
             (valid.replace(section, b'SYNTHETIC_SECRET ' + section), False),
             (valid.replace(section + b'\n', b''), False),
             (valid.replace(section + b'\n', section + b'\nnoise\n'), False),
             (valid.replace(fail + b'\n', b'FAIL: package-invalid\n' + fail + b'\n'), False),
             (b'FAIL: unknown\n' + valid, False), (valid[:-1], False))
    for data, expected in cases:
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
            evidence = SerialEvidence(log)
            assert evidence.outside_section_record() == (section.decode() if expected else None)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert (section.decode() + '\n' in output.getvalue()) == expected
            assert 'SYNTHETIC_SECRET' not in output.getvalue()
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(valid.replace(b'pre-', b'post-'))
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        assert output.getvalue() == ('E2E-TRANSPORT-DIAG: post-parser-rejected\n'
                                     'E2E-PARSER-CATEGORY: post-outside-section\n'
                                     'E2E-OUTSIDE-SECTION: post-events\n'
                                     'FAIL: status-transport-invalid\n')

def test_ssh_subcategory_requires_four_matching_adjacent_records_and_terminal_failure():
    for phase in ('pre', 'post'):
        diag = f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected'.encode()
        category = f'E2E-PARSER-CATEGORY: {phase}-outside-section'.encode()
        section = f'E2E-OUTSIDE-SECTION: {phase}-ssh'.encode()
        for shape in ('ssh-entry-shape', 'ssh-continuation-shape', 'ssh-transition-unknown'):
            marker = f'E2E-SSH-REJECTION: {phase}-{shape}'.encode()
            fail = b'FAIL: status-transport-invalid'
            valid = b'\n'.join((diag, category, section, marker, fail)) + b'\n'
            for data, accepted in (
                (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                (valid.replace(marker, marker.replace(phase.encode(), b'post' if phase == 'pre' else b'pre')), False),
                (valid.replace(section, b'E2E-OUTSIDE-SECTION: ' + phase.encode() + b'-events'), False),
                (valid.replace(category, b'E2E-PARSER-CATEGORY: ' + phase.encode() + b'-outside-field'), False),
                (valid.replace(diag, b'E2E-TRANSPORT-DIAG: pre-target-missing'), False),
                (valid.replace(marker, marker + b' SYNTHETIC_SECRET'), False),
                (valid.replace(marker, marker + b'\r\r'), False),
                (valid.replace(marker, b'SYNTHETIC_SECRET ' + marker), False),
                (valid.replace(marker + b'\n', marker + b'\nnoise\n'), False),
                (b'FAIL: package-invalid\n' + valid, False),
                (valid[:-1], False),
            ):
                with TemporaryDirectory() as tmp:
                    log = Path(tmp) / 'log'
                    log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
                    evidence = SerialEvidence(log)
                    assert evidence.ssh_rejection_record() == (marker.decode() if accepted else None)
                    output = StringIO()
                    with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                        await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                    assert (marker.decode() + '\n' in output.getvalue()) == accepted
                    assert 'SYNTHETIC_SECRET' not in output.getvalue()

def test_ssh_line_class_requires_five_matching_records_and_unknown_transition():
    for phase in ('pre', 'post'):
        prefix = (f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                  f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                  f'E2E-OUTSIDE-SECTION: {phase}-ssh\n'
                  f'E2E-SSH-REJECTION: {phase}-ssh-transition-unknown\n').encode()
        fail = b'FAIL: status-transport-invalid\n'
        for kind in ('public-label-missing-separator', 'other-colon-line', 'noncolon-line'):
            marker = f'E2E-SSH-LINE-CLASS: {phase}-{kind}'.encode()
            valid = prefix + marker + b'\n' + fail
            for data, accepted in (
                (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                (valid.replace(marker, marker.replace(phase.encode(), b'post' if phase == 'pre' else b'pre')), False),
                (valid.replace(marker, marker + b' SYNTHETIC_SECRET'), False),
                (valid.replace(marker, marker + b'\r\r'), False),
                (valid.replace(marker, marker + b'\x00'), False),
                (valid.replace(marker, b'prefix' + marker), False),
                (valid.replace(marker, b'E2E-SSH-LINE-CLASS: ' + phase.encode() + b'-private'), False),
                (valid.replace(b'ssh-transition-unknown', b'ssh-entry-shape'), False),
                (valid.replace(b'-ssh\n', b'-events\n'), False),
                (valid.replace(b'-outside-section\n', b'-outside-field\n'), False),
                (valid.replace(b'-parser-rejected\n', b'-target-missing\n'), False),
                (valid.replace(marker + b'\n', marker + b'\nnoise\n'), False),
                (b'FAIL: unknown\n' + valid, False),
                (valid[:-1], False),
            ):
                with TemporaryDirectory() as tmp:
                    log = Path(tmp) / 'log'
                    log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
                    evidence = SerialEvidence(log)
                    assert evidence.ssh_line_class_record() == (marker.decode() if accepted else None)
                    output = StringIO()
                    with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                        await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
                    assert (marker.decode() + '\n' in output.getvalue()) == accepted
                    assert 'SYNTHETIC_SECRET' not in output.getvalue()

def test_ssh_line_class_guest_filter_and_host_emit_identical_safe_markers():
    import subprocess
    import sys
    from host_runtime import ROOT
    for phase in ('pre', 'post'):
        for kind in ('public-label-missing-separator', 'other-colon-line', 'noncolon-line'):
            data = (f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                    f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                    f'E2E-OUTSIDE-SECTION: {phase}-ssh\n'
                    f'E2E-SSH-REJECTION: {phase}-ssh-transition-unknown\n'
                    f'E2E-SSH-LINE-CLASS: {phase}-{kind}\n'
                    'FAIL: status-transport-invalid\n').encode()
            with TemporaryDirectory() as tmp:
                log = Path(tmp) / 'log'
                log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
                guest = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                       capture_output=True, text=True, check=True)
                output = StringIO()
                with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                    await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
                assert output.getvalue() == guest.stdout
                assert 'SYNTHETIC_SECRET' not in guest.stdout + guest.stderr + output.getvalue()

def test_outside_label_requires_exact_adjacent_matching_category_and_first_terminal_failure():
    pre = b'E2E-TRANSPORT-DIAG: pre-parser-rejected'
    category = b'E2E-PARSER-CATEGORY: pre-outside-field'
    label = b'E2E-OUTSIDE-LABEL: pre-os'
    fail = b'FAIL: status-transport-invalid'
    valid = pre + b'\n' + category + b'\n' + label + b'\n' + fail + b'\n'
    for data, expected in (
        (valid, True), (valid.replace(b'\n', b'\r\n'), True),
        (valid.replace(label, b'E2E-OUTSIDE-LABEL: post-os'), False),
        (valid.replace(category, b'E2E-PARSER-CATEGORY: pre-peer-field'), False),
        (valid.replace(label, label + b' SYNTHETIC_SECRET'), False),
        (valid.replace(label, label + b'\r\r'), False),
        (valid.replace(label, label + b'\x00'), False),
        (valid.replace(label, b'SYNTHETIC_SECRET ' + label), False),
        (valid.replace(label + b'\n', b''), False),
        (valid.replace(label + b'\n', label + b'\nnoise\n'), False),
        (valid.replace(fail + b'\n', b'FAIL: package-invalid\n' + fail + b'\n'), False),
        (b'FAIL: unknown\n' + valid, False),
        (valid[:-1], False),
    ):
        with TemporaryDirectory() as tmp:
            log = Path(tmp) / 'log'
            log.write_bytes(b'password=SYNTHETIC_SECRET\n' + data)
            evidence = SerialEvidence(log)
            assert evidence.outside_label_record() == (label.decode() if expected else None)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert (label.decode() + '\n' in output.getvalue()) == expected
            assert 'SYNTHETIC_SECRET' not in output.getvalue()
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(valid.replace(b'pre-', b'post-'))
        evidence = SerialEvidence(log)
        assert evidence.outside_label_record() == 'E2E-OUTSIDE-LABEL: post-os'
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
            await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
        assert output.getvalue() == ('E2E-TRANSPORT-DIAG: post-parser-rejected\n'
                                     'E2E-PARSER-CATEGORY: post-outside-field\n'
                                     'E2E-OUTSIDE-LABEL: post-os\n'
                                     'FAIL: status-transport-invalid\n')

def test_guest_failure_filter_does_not_substring_print_transport_diagnostic():
    import subprocess
    import sys

    from host_runtime import ROOT
    code = b'E2E-TRANSPORT-DIAG: pre-initial-idle'
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(b'password=SYNTHETIC_SECRET\n' + code + b'\r\n' +
                        code + b' SYNTHETIC_SECRET\n' + code + b'\rSYNTHETIC_SECRET\n' +
                        code + b'\r\r\n' + code)
        result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                capture_output=True, text=True, check=True)
        assert result.stdout.splitlines() == [code.decode()]
        assert 'SYNTHETIC_SECRET' not in result.stdout + result.stderr


def test_guest_diagnostic_survives_cleanup_without_changing_partial_result():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        log = c.state / 'console.log'
        log.write_bytes(b'FAIL: baseline APK not installed\nFAIL: status-transport-invalid\n'
                        b'FAIL: unknown SYNTHETIC_SECRET\n')
        output = StringIO()
        def scenario(_):
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        def cleanup(_):
            log.unlink()
        with patch('host_scenario._verify_cleanup', side_effect=cleanup), redirect_stderr(output), \
             unittest.TestCase().assertRaises(HostGateError) as error:
            _execute(c, scenario)
        assert error.exception.reason == 'baseline_guest_failure'
        assert error.exception.__context__ is None
        assert not log.exists()
        assert output.getvalue() == 'FAIL: baseline APK not installed\n'
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'baseline_guest_failure'}


def test_missing_checkpoint_classifies_collector_exit_and_timeout_without_secret():
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'log'
        log.write_bytes(b'password=SYNTHETIC_SECRET\nFAIL: status-transport-invalid\n')
        with unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_guest_failure'
        assert 'SYNTHETIC_SECRET' not in repr(error.exception)
        log.write_bytes(b'password=SYNTHETIC_SECRET\nFAIL: unknown\n')
        with unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_collector_exit'
        log.write_bytes(b'password=SYNTHETIC_SECRET\n')
        with unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(log), BASE, collector=lambda: None, attempts=1, pause=lambda _: None)
        assert error.exception.reason == 'baseline_phase_timeout'


def config(tmp, mode=RunMode.VERSION):
    root = Path(tmp)
    return RunConfig('x86_64', root / 'image', mode, NEW, BASE, root / 'fixture', root / 'state',
                     'peer', 'e2elocal', root / 'apk' if mode != RunMode.FRESH else None,
                     'a'*40, '1', '1', 'b'*64)


def test_migration_requires_prefix_and_reference_and_resumes_only_after_helper():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        log.write_bytes(PREFIX.replace(b'UPGRADE-P2P-PASS\n', b''))
        class Fixture:
            peer_ip = BASE
            server_ip = '192.0.2.1'
            peer_token = 'token'
        with patch('host_scenario.run_checked') as command:
            with unittest.TestCase().assertRaises(HostGateError):
                migrate_server(c, Fixture(), SerialEvidence(log), '100.4.5.6', collector=lambda: 1)
            command.assert_not_called()


def test_host_versions_and_mode_entrypoints_use_measured_evidence():
    from host_scenario import _simple_final
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'console.log'
        log.write_bytes(b'E2E-MOUNT-OK\nP2P-OVERLAY-PASS\nRELAY-STOP-BEGIN\n'
                        b'RELAY-STOP-DONE\nRELAY-SERVICE-LAUNCHED\n'
                        b'E2E-GUEST-VERSION: 0.84.0\nRELAY-OVERLAY-PASS\n')
        assert _simple_final(SerialEvidence(log), NEW, RunMode.FRESH, collector=lambda: None) == NEW
        log.write_bytes(b'CONFFILE-UPGRADE-PASS\n' + log.read_bytes())
        assert _simple_final(SerialEvidence(log), NEW, RunMode.CONFFILE, collector=lambda: None) == NEW
        log.write_bytes(log.read_bytes().replace(b'0.84.0', b'0.82.0'))
        with unittest.TestCase().assertRaises(HostGateError):
            _simple_final(SerialEvidence(log), NEW, RunMode.CONFFILE, collector=lambda: None)


def test_peer_status_uses_same_owned_docker_daemon_as_fixture():
    from host_scenario import _peer_status
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'peer_token': 'owned'})()
        peer_id = 'a' * 64
        status = ('Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\n'
                  'Daemon version: 0.82.0\n')
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        with patch.dict('os.environ', hostile), \
             patch('host_runtime.run_checked', side_effect=[c.peer + '\n', peer_id + '\n', 'owned\n']) as owned, \
             patch('host_scenario.run_checked', return_value=status) as command:
            assert _peer_status(c, fixture, 'reference_before_invalid') == BASE
        calls = owned.call_args_list + command.call_args_list
        assert len(calls) == 4
        assert [call.args[0][:2] for call in calls] == [
            ['docker', 'ps'], ['docker', 'inspect'], ['docker', 'inspect'], ['docker', 'exec']]
        for call in calls:
            assert call.kwargs.get('env') == {
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME': str(c.fixture_work.parent), 'LANG': 'C'}


def test_server_image_measurement_binds_compose_id_owner_and_version():
    from host_scenario import _server_image
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c = RunConfig(c.arch, c.image, c.mode, c.candidate_version, c.fixture_version,
                      Path(tmp) / 'nbfixture-123456-x86-64', c.state, c.peer, c.run_id)
        old_id = 'a' * 64
        def image(version=BASE, identity=old_id, service='netbird-server', project=None):
            return json.dumps({'Id': identity, 'Config': {
                'Image': 'netbirdio/netbird-server:' + version,
                'Labels': {'com.docker.compose.project': project or c.fixture_work.name,
                           'com.docker.compose.service': service}}, 'State': {'Running': True}})
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        for inspected, expected_error in ((image(), None), (image(version=NEW), 'server_image_invalid'),
                                          (image(identity='b'*64), 'server_image_invalid'),
                                          (image(service='other'), 'server_image_invalid'),
                                          (image(project='foreign'), 'server_image_invalid')):
            with patch.dict('os.environ', hostile), \
                 patch('host_scenario.run_checked', side_effect=[old_id + '\n', inspected]) as command:
                if expected_error is None:
                    assert _server_image(c, BASE, upgraded=False) == (BASE, old_id)
                else:
                    with unittest.TestCase().assertRaises(HostGateError) as error:
                        _server_image(c, BASE, upgraded=False)
                    assert error.exception.reason == expected_error
                assert command.call_args_list[1].args[0][-1] == old_id
                for call in command.call_args_list:
                    assert call.kwargs.get('env') == {
                        'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                        'HOME': str(c.fixture_work.parent), 'LANG': 'C'}
        with patch('host_scenario.run_checked', side_effect=[old_id + '\n', image()]):
            with unittest.TestCase().assertRaises(HostGateError):
                _server_image(c, NEW, upgraded=True)


def test_server_image_mismatch_or_reused_container_blocks_resume():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        for observations, reason, helper_calls in (
            ([(NEW, 'a'*64)], 'server_image_invalid', 0),
            ([(BASE, 'a'*64), (BASE, 'b'*64)], 'server_image_invalid', 1),
            ([(BASE, 'a'*64), (NEW, 'a'*64)], 'server_image_invalid', 1)):
            def cli(argv, **kwargs):
                if argv[0].endswith('upgrade-server.sh'):
                    return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
                return status
            with patch('host_scenario._server_image', side_effect=(
                    [HostGateError(reason)] if helper_calls == 0 else
                    [observations[0], HostGateError(reason) if observations[1][0] == BASE else observations[1]])), \
                 patch('host_scenario._container_owned', return_value='b'*64), \
                 patch('host_scenario.run_checked', side_effect=cli) as command:
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
                assert error.exception.reason == reason
                assert sum(call.args[0][0].endswith('upgrade-server.sh') for call in command.call_args_list) == helper_calls
                assert not (c.state / 'config/continue-server-upgrade').exists()


def test_server_helper_verified_id_must_match_measured_new_container():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        def cli(argv, **kwargs):
            if argv[0].endswith('upgrade-server.sh'):
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'c'*64 + '\n'
            return status
        with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
            assert error.exception.reason == 'server_image_invalid'
        assert not (c.state / 'config/continue-server-upgrade').exists()


def test_server_migration_runs_after_real_prefix_and_stages_are_fixed():
    from host_scenario import _stage
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        log.write_bytes(PREFIX)
        class Fixture:
            peer_ip = '100.4.5.7'
            server_ip = '192.0.2.1'
            peer_token = 'token'
        status = ('Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\n'
                  'Daemon version: 0.82.0\n')
        hostile = {'VERSION_UPGRADE_APK': '/nonexistent/ambient.apk',
                   'UPGRADE_APK': '/nonexistent/other.apk',
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        def cli(argv, **kwargs):
            if argv[0] in ('docker', 'python3'):
                assert kwargs.get('env') == {
                    'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                    'HOME': str(c.fixture_work.parent), 'LANG': 'C'}
            if argv[0].endswith('upgrade-server.sh'):
                assert kwargs['env']['PATH'] == '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
                assert kwargs['env']['LANG'] == 'C'
                assert not set(kwargs['env']) & set(hostile)
                assert not (c.state / 'config/continue-server-upgrade').exists()
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
            return status
        with patch.dict('os.environ', hostile), \
             patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]) as images, \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            measured = migrate_server(c, Fixture(), SerialEvidence(log), '100.4.5.6')
            assert (measured.reference_before, measured.reference_after,
                    measured.server_before, measured.server_after) == (BASE, BASE, BASE, NEW)
            assert images.call_count == 2
        assert (c.state / 'config/continue-server-upgrade').exists()
        stage = c.state / 'stage'
        for data in (b'verify_health_api_invalid\x00\n', b'verify_health_api_invalid\nSECRET',
                     b'unknown\n', b'verify_health_api_invalid\r\n'):
            stage.write_bytes(data)
            assert _stage(stage) is None
        stage.write_bytes(b'verify_health_api_invalid\n')
        assert _stage(stage) == 'verify_health_api_invalid'


def test_complete_upgrade_uses_one_owned_fixture_and_exact_success_schema():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        (c.fixture_work / 'state').mkdir(parents=True)
        (c.fixture_work / 'state/setup-key').write_text('synthetic-secret')
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'config/setup-key').write_text('synthetic-secret')
        (c.state / 'console.log').write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0])
        class Fixture:
            enters = 0
            peer_ip = '100.4.5.7'
            server_ip = '192.0.2.1'
            peer_token = 'token'
            def __init__(self, _): pass
            def __enter__(self):
                type(self).enters += 1
                return self
            def __exit__(self, *_): pass
        class VM:
            def __init__(self, *_args, **_kwargs): pass
            def __enter__(self):
                self.serial_collector = self
                return self
            def __exit__(self, *_): pass
            def start_serial_collector(self): pass
            def poll(self): return None
        def migrate(config, fixture, evidence, ip, **kwargs):
            assert Fixture.enters == 1
            assert (c.state / 'config/continue-upgrade').exists()
            assert await_client_prefix(evidence, BASE, NEW) == ip
            (c.state / 'console.log').write_bytes(PREFIX + FINAL)
            (c.state / 'config/continue-server-upgrade').touch()
            from host_scenario import MigrationEvidence
            return MigrationEvidence(BASE, BASE, BASE, NEW, 'b'*64)
        def identity(_config, _fixture, _ip, _filename, mode, _reason):
            if mode == 'baseline':
                (c.state / 'console.log').write_bytes(PREFIX)
        with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
             patch('host_scenario._peer_status', return_value=BASE), \
             patch('host_scenario._identity', side_effect=identity), patch('host_scenario.migrate_server', side_effect=migrate), \
             patch('host_scenario._server_image', return_value=(NEW, 'b'*64)), \
             patch('host_scenario._verify_cleanup'):
            run_version_upgrade(c)
        result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
        assert len(result) == 33
        assert result['baseline_version'] == BASE
        assert result['candidate_guest_version'] == NEW
        assert result['reference_version'] == BASE
        assert result['server_after_version'] == NEW
        assert all(value is True for value in result.values() if isinstance(value, bool))
        assert 'synthetic-secret' not in repr(result)
        Fixture.enters = 0
        (c.state / 'config/setup-key').write_text('synthetic-secret')
        (c.state / 'config/continue-upgrade').unlink()
        (c.state / 'console.log').write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0])
        with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
             patch('host_scenario._peer_status', return_value=BASE), \
             patch('host_scenario._identity', side_effect=identity), \
             patch('host_scenario.migrate_server', side_effect=migrate), \
             patch('host_scenario._server_image', return_value=(NEW, 'c'*64)), \
             patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError):
                run_version_upgrade(c)
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'reference_final_changed'}


def test_fresh_and_conffile_use_distinct_serial_proofs_and_cleanup():
    from host_scenario import run_fresh, run_conffile_upgrade
    for mode, route in ((RunMode.FRESH, run_fresh), (RunMode.CONFFILE, run_conffile_upgrade)):
        with TemporaryDirectory() as tmp:
            c = config(tmp, mode)
            (c.fixture_work / 'state').mkdir(parents=True)
            (c.fixture_work / 'state/setup-key').write_text('synthetic-secret')
            c.state.mkdir()
            (c.state / 'console.log').write_bytes(
                (b'CONFFILE-UPGRADE-PASS\n' if mode == RunMode.CONFFILE else b'') +
                b'P2P-OVERLAY-PASS\nE2E-GUEST-VERSION: 0.84.0\nRELAY-OVERLAY-PASS\n')
            class Fixture:
                peer_ip = '100.4.5.7'
                server_ip = '192.0.2.1'
                peer_token = 'token'
                def __init__(self, _): pass
                def __enter__(self): return self
                def __exit__(self, *_): pass
            class VM:
                def __init__(self, *_args, **_kwargs): pass
                def __enter__(self):
                    self.serial_collector = self
                    return self
                def __exit__(self, *_): pass
                def start_serial_collector(self): pass
                def poll(self): return None
            with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
                 patch('host_scenario._peer_status', return_value=NEW), \
                 patch('host_scenario._verify_cleanup') as verify:
                route(c)
                verify.assert_called_once_with(c)
            assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
                'p2p_connection': True, 'p2p_payload': True, 'relay_connection': True,
                'relay_payload': True, 'guest_version': NEW, 'reference_version': NEW}


def test_failed_resume_signal_yields_fixed_reason_after_migration():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'config/continue-server-upgrade').touch()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        def cli(argv, **kwargs):
            if argv[0].endswith('upgrade-server.sh'):
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
            return status
        with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
            assert error.exception.reason == 'resume_signal_failed'


def test_post_server_reference_failure_distinguishes_status_from_identity_without_resume():
    from host_scenario import _execute
    secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
    for boundary, expected in (('status', 'status-check'), ('identity', 'identity-compare')):
        with TemporaryDirectory() as tmp:
            c = config(tmp)
            c.state.mkdir()
            (c.state / 'config').mkdir()
            (c.state / 'console.log').write_bytes(PREFIX)
            fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                            'peer_token': 'owned'})()
            events = []
            def status(_config, _fixture, reason):
                events.append(('status', reason))
                if reason == 'reference_after_changed' and boundary == 'status':
                    raise HostGateError(reason) from ValueError(secret)
                return BASE
            def identity(_config, _fixture, ip, filename, mode, reason):
                events.append(('identity', reason, mode))
                if reason == 'reference_after_changed' and boundary == 'identity':
                    raise HostGateError(reason) from ValueError(secret)
            def cli(argv, **kwargs):
                if argv[0].endswith('upgrade-server.sh'):
                    return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
                raise AssertionError('unexpected command')
            with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
                 patch('host_scenario._peer_status', side_effect=status), \
                 patch('host_scenario._identity', side_effect=identity), \
                 patch('host_scenario.run_checked', side_effect=cli), \
                 patch('host_scenario._verify_cleanup'):
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    _execute(c, lambda _: migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'),
                                                         '100.4.5.6', collector=lambda: None, pause=lambda _: None))
            assert error.exception.reason == 'reference_after_changed'
            assert error.exception.stage == expected
            assert error.exception.__context__ is None
            assert not (c.state / 'config/continue-server-upgrade').exists()
            assert events[:4] == [('status', 'reference_before_invalid'),
                                  ('identity', 'reference_before_invalid', 'baseline'),
                                  ('identity', 'guest_identity_changed', 'compare'),
                                  ('status', 'reference_after_changed')]
            if boundary == 'identity':
                assert events[4] == ('identity', 'reference_after_changed', 'compare')
            else:
                assert len(events) == 4
            result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
            assert result == {'version_upgrade': True, 'server_migration': False,
                              'server_migration_reason': 'reference_after_changed',
                              'server_migration_stage': expected}
            assert secret not in repr(error.exception) + json.dumps(result)


def test_partial_stage_requires_exact_reason_pair_and_surviving_cleanup():
    from host_scenario import _execute
    for reason, stage, expected in (
            ('reference_after_changed', 'status-check', 'status-check'),
            ('reference_after_changed', 'identity-compare', 'identity-compare'),
            ('reference_after_changed', 'arbitrary-secret', None),
            ('reference_after_changed', ['status-check'], None),
            ('reference_after_changed', {'stage': 'status-check'}, None),
            ('server_transition_failed', 'verify_health_api_invalid', 'verify_health_api_invalid'),
            ('server_transition_failed', 'status-check', None),
            ('reference_before_invalid', 'status-check', None),
            ('guest_identity_changed', 'identity-compare', None),
            ('reference_final_changed', 'identity-compare', None)):
        with TemporaryDirectory() as tmp:
            c = config(tmp)
            with patch('host_scenario._verify_cleanup'):
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    _execute(c, lambda _: (_ for _ in ()).throw(HostGateError(reason, cast(Any, stage))))
            result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
            assert result.get('server_migration_stage') == expected
            assert error.exception.stage == expected
            assert result['server_migration_reason'] == reason
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        with patch('host_scenario._verify_cleanup', side_effect=HostGateError('cleanup_failed')):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, lambda _: (_ for _ in ()).throw(
                    HostGateError('reference_after_changed', 'status-check')))
        assert error.exception.stage is None
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'cleanup_failed'}


def test_remaining_tunnel_preserves_fixture_recovery_state():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.fixture_work.mkdir()
        (c.fixture_work / 'owner-marker').write_text(str(c.fixture_work) + '\n')
        from host_runtime import Fixture
        f = Fixture(c)
        f.started = True
        f.peer_created = True
        with patch('host_runtime._container_owned', side_effect=['b'*64, None]), \
             patch('host_runtime.host_link_exists', return_value=True), \
             patch('host_runtime.run_checked', return_value='') as command:
            assert f._cleanup() is True
        assert c.fixture_work.exists()
        assert not any(call.args[0][0].endswith('stop.sh') for call in command.call_args_list)


def test_foreign_tunnel_replacement_is_never_deleted():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        from host_runtime import Fixture
        f = Fixture(c)
        f.peer_created = True
        with patch('host_runtime._container_owned', return_value='b'*64), \
             patch('host_runtime.host_link_exists', return_value=True), \
             patch('host_runtime.run_checked') as command:
            assert f._cleanup() is True
        assert not any(args[0][:4] == ['ip', 'link', 'del', 'wt0'] for args in command.call_args_list)


def test_cli_dispatches_modes_and_rejects_bad_argv_without_secrets():
    import run_e2e
    with TemporaryDirectory() as tmp:
        for mode, name in ((RunMode.FRESH, 'run_fresh'),
                           (RunMode.CONFFILE, 'run_conffile_upgrade'),
                           (RunMode.VERSION, 'run_version_upgrade')):
            c = config(tmp, mode)
            with patch('run_e2e.RunConfig.from_env', return_value=c), \
                 patch('run_e2e.' + name) as scenario:
                assert run_e2e.main(['x86_64', str(c.image)], {}) == 0
                scenario.assert_called_once_with(c)
        assert run_e2e.main([], {}) == 2


def test_cli_preflight_failure_writes_only_fixed_partial():
    import run_e2e
    with TemporaryDirectory() as tmp:
        secret = 'SYNTHETIC_SECRET'
        with patch('run_e2e.RunConfig.from_env', side_effect=RuntimeError(secret)):
            assert run_e2e.main(['x86_64', 'missing'], {'E2E_RESULT_DIR': tmp,
                                'VERSION_UPGRADE_APK': 'candidate'}) == 1
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'server_transition_failed'}


def test_independent_cleanup_uses_exact_run_id_and_fails_closed():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c = RunConfig(c.arch, c.image, c.mode, c.candidate_version, c.fixture_version,
                      Path(tmp) / 'nbfixture-123456-x86-64', c.state, c.peer, c.run_id)
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        with patch.dict('os.environ', hostile), \
             patch('host_scenario.run_checked', side_effect=HostGateError('command_failed')) as command:
            with unittest.TestCase().assertRaises(HostGateError):
                _execute(c, lambda _: {'p2p_connection': True})
            assert command.call_args.kwargs['env'] == {
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME': str(c.fixture_work.parent), 'LANG': 'C',
                'RUNNER_TEMP': str(c.state.parent), 'GITHUB_RUN_ID': '123456'}
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'cleanup_failed'}


def test_failed_scenario_still_runs_independent_cleanup_gate():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        with patch('host_scenario._verify_cleanup', side_effect=HostGateError('cleanup_failed')) as verify:
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, lambda _: (_ for _ in ()).throw(HostGateError('client_phase_invalid')))
            verify.assert_called_once_with(c)
            assert error.exception.reason == 'cleanup_failed'
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text())['server_migration_reason'] == 'cleanup_failed'


def test_host_exception_cannot_retain_private_exception_context():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        def fail(_):
            raise RuntimeError('SYNTHETIC_SECRET')
        with patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, fail)
        assert error.exception.__context__ is None
        assert 'SYNTHETIC_SECRET' not in repr(error.exception)


def test_cleanup_failure_cannot_produce_success_artifact():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        class BadFixture:
            def __enter__(self):
                raise HostGateError('fixture_start_failed')
            def __exit__(self, *args):
                pass
        with patch('host_scenario.Fixture', return_value=BadFixture()), \
             patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError):
                run_version_upgrade(c)
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'server_transition_failed'}
