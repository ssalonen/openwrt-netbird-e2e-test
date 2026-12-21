"""Exact serial proof and first-failure contract for the host serial boundary."""
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from host_runtime import HostGateError
from host_serial import (SerialEvidence, await_baseline, await_client_prefix,
                         await_final, _simple_final)
from host_runtime import RunMode
from serial_test_fixtures import BASE, NEW, PREFIX, FINAL


def test_serial_interface_requires_ordered_lf_or_crlf_and_first_terminal_failure():
    prefix = (b'E2E-BASELINE-VERSION: 0.82.0\nE2E-BASELINE-IP: 100.4.5.6\n'
              b'UPGRADE-BASELINE-P2P-PASS\nUPGRADE-BASELINE-READY\n'
              b'UPGRADE-IN-PLACE-PASS\nUPGRADE-IP-PASS\nUPGRADE-STATE-PASS\n'
              b'UPGRADE-KEYLESS-PASS\nUPGRADE-P2P-PASS\nP2P-OVERLAY-PASS\nUPGRADE-REBOOT-PASS\n'
              b'E2E-CLIENT-VERSION: 0.84.0\nUPGRADE-RELAY-PASS\nUPGRADE-CLIENT-PHASE-READY\n')
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'serial'
        for data in (prefix, prefix.replace(b'\n', b'\r\n')):
            log.write_bytes(data.split(b'UPGRADE-IN-PLACE-PASS')[0])
            assert await_baseline(SerialEvidence(log), '0.82.0', attempts=1) == '100.4.5.6'
            log.write_bytes(data)
            assert await_client_prefix(SerialEvidence(log), '0.82.0', '0.84.0', attempts=1) == '100.4.5.6'
        log.write_bytes(prefix.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\r\r\n'))
        with unittest.TestCase().assertRaises(HostGateError):
            await_client_prefix(SerialEvidence(log), '0.82.0', '0.84.0', attempts=1)
        log.write_bytes(b'FAIL: package-invalid\nE2E-TRANSPORT-DIAG: pre-initial-idle\n'
                        b'FAIL: status-transport-invalid\n')
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(log), '0.82.0', collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_guest_failure'
        assert output.getvalue() == 'FAIL: package-invalid\n'

def test_retired_shell_failure_is_not_an_exact_host_failure():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        path.write_bytes(b'FAIL: baseline APK not installed\n')
        evidence = SerialEvidence(path)
        assert evidence.fixed_failure_record() is None
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_collector_exit'
        assert output.getvalue() == ''


def test_host_omits_retired_text_category_but_reports_active_transport_failure():
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        path.write_bytes(b'E2E-PARSER-CATEGORY: pre-peer-field\n'
                         b'E2E-TRANSPORT-DIAG: pre-parser-rejected\r\n'
                         b'FAIL: status-transport-invalid\n')
        output = StringIO()
        with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
            await_baseline(SerialEvidence(path), BASE, collector=lambda: 1, attempts=1)
        assert error.exception.reason == 'baseline_guest_failure'
        assert output.getvalue() == ('E2E-TRANSPORT-DIAG: pre-parser-rejected\n'
                                     'FAIL: status-transport-invalid\n')


def test_retired_marker_before_active_transport_chain_keeps_first_terminal_boundary():
    active = b'E2E-TRANSPORT-DIAG: pre-parser-rejected\nFAIL: status-transport-invalid\n'
    old = b'E2E-PARSER-CATEGORY: pre-peer-field\n'
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / 'serial'
        for data, diagnostic in ((old + active, True),
                                 (old + b'FAIL: baseline APK not installed\n' + active, False)):
            path.write_bytes(data)
            evidence = SerialEvidence(path)
            assert evidence.transport_diagnostic_record() == (
                'E2E-TRANSPORT-DIAG: pre-parser-rejected' if diagnostic else None)
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError):
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert output.getvalue() == (
                'E2E-TRANSPORT-DIAG: pre-parser-rejected\nFAIL: status-transport-invalid\n'
                if diagnostic else '')
            assert 'PARSER-CATEGORY' not in output.getvalue()


def test_first_complete_terminal_blocks_later_fixed_failure_and_phase_proof():
    active = b'E2E-TRANSPORT-DIAG: pre-parser-rejected\nFAIL: status-transport-invalid\n'
    with TemporaryDirectory() as tmp:
        log = Path(tmp) / 'serial'
        for first in (b'FAIL: retired secret=SYNTHETIC_SECRET\n',
                      b'FAIL: retired secret=SYNTHETIC_SECRET\r\n',
                      b'FAIL: package-invalid\r\r\n',
                      b'prefix FAIL: package-invalid\n'):
            log.write_bytes(first + active)
            evidence = SerialEvidence(log)
            assert evidence.fixed_failure_record() is None
            assert evidence.transport_diagnostic_record() is None
            output = StringIO()
            with redirect_stderr(output), unittest.TestCase().assertRaises(HostGateError) as error:
                await_baseline(evidence, BASE, collector=lambda: 1, attempts=1)
            assert error.exception.reason == 'baseline_collector_exit'
            assert output.getvalue() == ''
            assert 'SYNTHETIC_SECRET' not in repr(error.exception)
        log.write_bytes(PREFIX[:PREFIX.index(b'UPGRADE-IN-PLACE-PASS')] +
                        b'prefix FAIL: package-invalid\n')
        evidence = SerialEvidence(log)
        with unittest.TestCase().assertRaises(HostGateError):
            evidence.proof()
        with unittest.TestCase().assertRaises(HostGateError):
            await_baseline(evidence, BASE, collector=lambda: 0, attempts=1)
        log.write_bytes(b'FAIL: package-invalid\r\n' + active)
        assert SerialEvidence(log).fixed_failure_record() == 'FAIL: package-invalid'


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
                assert output.getvalue() == ''
                assert error.exception.reason == 'baseline_collector_exit'
            else:
                assert output.getvalue() == ('E2E-PAYLOAD-LAST-STAGE: ' + expected +
                                             '\nFAIL: payload-invalid\n')
            assert error.exception.reason == ('baseline_collector_exit' if expected == 'no-diagnostic'
                                              else 'baseline_guest_failure')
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
    from host_serial import _payload_fetch_classes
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
             (b'FAIL: unknown\n' + code + b'\n' + transport_fail + b'\n', None, None),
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
            assert output.getvalue() == ((expected + '\n') if expected else '') + (
                failure.decode() + '\n' if failure else '')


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


def test_host_versions_and_mode_entrypoints_use_measured_evidence():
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
