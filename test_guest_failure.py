"""Complete-record-only console excerpt contract; no untrusted serial reaches logs."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SECRET = b'SYNTHETIC_SECRET_DO_NOT_LOG'
MARKERS = (
    b'UPGRADE-STAGE: baseline-p2p',
    b'UPGRADE-BASELINE-READY',
    b'FAIL: status-transport-invalid',
    b'E2E-FETCH-DIAG: required-transport-not-in-status',
    b'E2E-TRANSPORT-DIAG: pre-initial-idle',
    b'E2E-PARSER-CATEGORY: pre-peer-field',
    b'E2E-PARSER-CATEGORY: post-outside-section',
    b'E2E-OUTSIDE-LABEL: pre-os',
    b'E2E-OUTSIDE-LABEL: post-unknown',
    b'E2E-CANDIDATE-ACTUAL: unavailable',
    b'E2E-CANDIDATE-ACTUAL: 0.82.0 0.84.0',
)


class FailureFilterTests(unittest.TestCase):
    def test_server_proof_stage_is_first_failure_paired_and_cap_atomic(self):
        diag = b'E2E-TRANSPORT-DIAG: pre-target-mismatch'
        fail = b'FAIL: status-transport-invalid'
        p2p = b'UPGRADE-STAGE: server-p2p-proof'
        relay = b'UPGRADE-STAGE: server-relay-proof'
        passed = b'UPGRADE-SERVER-P2P-PASS'
        later = b''.join(marker + b'\n' for marker in MARKERS[:9])
        for prefix, stage in ((b'', p2p), (passed + b'\n', relay)):
            for ending in (b'\n', b'\r\n'):
                with self.subTest(stage=stage, ending=ending):
                    chain = prefix + ending.join((stage, diag, fail, b''))
                    lines = self.run_filter(chain + later)
                    self.assertEqual(lines[:3], [stage.decode(), diag.decode(), fail.decode()])
                    self.assertEqual(len(lines), 8)
                    self.assertEqual(lines[3:], [marker.decode() for marker in MARKERS[4:9]])

    def test_server_proof_stage_omitted_when_evidence_ambiguous(self):
        diag = b'E2E-TRANSPORT-DIAG: pre-target-mismatch'
        fail = b'FAIL: status-transport-invalid'
        p2p = b'UPGRADE-STAGE: server-p2p-proof'
        relay = b'UPGRADE-STAGE: server-relay-proof'
        passed = b'UPGRADE-SERVER-P2P-PASS'
        valid = p2p + b'\n' + diag + b'\n' + fail + b'\n'
        cases = (
            p2p + b'\n' + valid,
            b'E2E-TRANSPORT-DIAG: pre-target-mismatch\r\r\n' + valid,
            b'prefix' + diag + b'\n' + valid,
            b'prefix' + p2p + b'\n' + valid,
            p2p + b'\r\r\n' + valid,
            p2p + b'=' + SECRET + b'\n' + valid,
            valid.replace(p2p + b'\n' + diag, p2p + b'\nprivate=' + SECRET + b'\n' + diag),
            valid.replace(p2p + b'\n', p2p + b'\r\r\n'),
            valid.replace(diag + b'\n', diag + b'\r\r\n'),
            valid.replace(diag + b'\n', diag + b'\n' + diag + b'\n'),
            valid.replace(fail + b'\n', fail + b'\r\r\n'),
            valid.replace(diag, b'E2E-TRANSPORT-DIAG: post-target-mismatch'),
            valid.replace(fail, b'FAIL: payload-invalid'),
            b'FAIL: package-invalid\n' + valid,
            relay + b'\n' + diag + b'\n' + fail + b'\n',
            passed + b'\r\r\n' + relay + b'\n' + diag + b'\n' + fail + b'\n',
            passed + b'\nprivate=' + SECRET + b'\n' + relay + b'\n' + diag + b'\n' + fail + b'\n',
            passed + b'\n' + relay + b'\n' + p2p + b'\n' + diag + b'\n' + fail + b'\n',
            p2p + b'\n' + passed + b'\n' + diag + b'\n' + fail + b'\n',
        )
        for data in cases:
            with self.subTest(data=data[:100]):
                lines = self.run_filter(data)
                self.assertNotIn(p2p.decode(), lines)
                self.assertNotIn(relay.decode(), lines)
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))

    def test_retry_sleep_diagnostic_is_exact_first_failure_only(self):
        chain = (b'E2E-TRANSPORT-DIAG: pre-retry-sleep-failed\n'
                 b'FAIL: status-transport-invalid\n')
        self.assertEqual(self.run_filter(b'private=' + SECRET + b'\n' + chain),
                         ['E2E-TRANSPORT-DIAG: pre-retry-sleep-failed',
                          'FAIL: status-transport-invalid'])
        self.assertEqual(self.run_filter(chain.replace(b'pre-retry-', b'pre-retry-' + SECRET)),
                         ['FAIL: status-transport-invalid'])

    def test_tail_limit_keeps_first_version_chain_atomic(self):
        subtype = b'E2E-CONTROL-SUBCATEGORY: daemon-state-idle'
        control = b'E2E-JSON-CATEGORY: control-field-or-state'
        peer = b'E2E-JSON-CATEGORY: peer-field-or-state'
        schema = b'E2E-VERSION-DIAG: schema-rejected'
        mismatch = b'E2E-VERSION-DIAG: version-mismatch'
        fail = b'FAIL: status-versions-invalid'
        later = tuple(marker for marker in MARKERS if marker != b'FAIL: status-transport-invalid')[:9]
        self.assertEqual(len(later), 9)
        suffix = b''.join(marker + b'\n' for marker in later)
        for chain, retained in (
            ((subtype, control, schema, fail), (subtype, control, schema, fail)),
            ((peer, schema, fail), (peer, schema, fail)),
            ((mismatch, fail), (mismatch, fail)),
        ):
            with self.subTest(chain=chain):
                lines = self.run_filter(b'private=' + SECRET + b'\n' +
                                        b''.join(marker + b'\r\n' for marker in chain) + suffix)
                self.assertEqual(lines, [marker.decode() for marker in retained] +
                                 [marker.decode() for marker in later[-(8 - len(retained)):]])
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))

    def test_tail_limit_does_not_reserve_invalid_or_second_version_chain(self):
        subtype = b'E2E-CONTROL-SUBCATEGORY: daemon-state-idle'
        category = b'E2E-JSON-CATEGORY: control-field-or-state'
        diag = b'E2E-VERSION-DIAG: schema-rejected'
        fail = b'FAIL: status-versions-invalid'
        valid = b'\n'.join((subtype, category, diag, fail)) + b'\n'
        later = b''.join(marker + b'\n' for marker in MARKERS if marker != b'FAIL: status-transport-invalid')
        for data in (
            valid[:-1], valid.replace(b'\n', b'\r\r\n'),
            valid.replace(subtype, subtype + SECRET),
            valid.replace(category, category + SECRET),
            valid.replace(diag, diag + SECRET),
            valid.replace(fail, fail + SECRET),
            valid.replace(diag + b'\n', diag + b'\nnoise\n'),
            subtype + SECRET + b'\n' + valid,
            subtype + b'\n' + valid,
            category + SECRET + b'\n' + valid,
            diag + SECRET + b'\n' + valid,
            subtype + SECRET + b'\n' + diag + b'\n' + fail + b'\n',
            subtype + SECRET + b'\nUPGRADE-STAGE: baseline-p2p\n' + diag + b'\n' + fail + b'\n',
            valid.replace(category, b'E2E-JSON-CATEGORY: peer-field-or-state'),
            b'FAIL: package-invalid\n' + valid,
            b'FAIL: status-versions-invalid\n' + valid,
        ):
            with self.subTest(data=data[:100]):
                lines = self.run_filter(b'private=' + SECRET + b'\n' + data + later)
                self.assertEqual(len(lines), 8)
                self.assertNotIn(subtype.decode(), lines)
                self.assertNotIn(category.decode(), lines)
                if b'UPGRADE-STAGE: baseline-p2p\n' in data:
                    self.assertNotIn(diag.decode(), lines)
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))
        lines = self.run_filter(valid + later + valid)
        self.assertEqual(lines[:4], [marker.decode() for marker in (subtype, category, diag, fail)])
        self.assertEqual(len(lines), 8)

    def test_tail_limit_keeps_first_failure_payload_chain_atomic(self):
        later = b''.join(marker + b'\n' for marker in (
            MARKERS[0], MARKERS[1], MARKERS[3], MARKERS[4], MARKERS[5], MARKERS[6], MARKERS[7]))
        for chain, expected in (
            (b'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
             b'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero\n'
             b'FAIL: payload-invalid\n',
             ['E2E-PAYLOAD-DIAG: fetch-unavailable',
              'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero', 'FAIL: payload-invalid']),
            (b'E2E-PAYLOAD-DIAG: nonce-mismatch\nFAIL: payload-invalid\n',
             ['E2E-PAYLOAD-DIAG: nonce-mismatch', 'FAIL: payload-invalid']),
            (b'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
             b'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero\r\r\n'
             b'FAIL: payload-invalid\n', []),
            (b'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
             b'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero\n'
             b'FAIL: package-invalid\n', []),
        ):
            with self.subTest(chain=chain):
                lines = self.run_filter(b'private=' + SECRET + b'\n' + chain + later)
                for marker in ('E2E-PAYLOAD-DIAG: fetch-unavailable',
                               'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero',
                               'E2E-PAYLOAD-DIAG: nonce-mismatch'):
                    self.assertEqual(marker in lines, marker in expected)
                if expected:
                    self.assertEqual(lines[:len(expected)], expected)
                    self.assertEqual(len(lines), 8)
                    remaining = ((MARKERS[3], MARKERS[4], MARKERS[5], MARKERS[6], MARKERS[7])
                                 if len(expected) == 3 else
                                 (MARKERS[1], MARKERS[3], MARKERS[4], MARKERS[5], MARKERS[6], MARKERS[7]))
                    self.assertEqual(lines[len(expected):], [marker.decode() for marker in remaining])
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))

    def test_fetch_class_only_in_unique_first_failure_chain(self):
        parent = b'E2E-PAYLOAD-DIAG: fetch-unavailable'
        label = b'E2E-PAYLOAD-FETCH-CLASS: other-command-nonzero'
        fail = b'FAIL: payload-invalid'
        valid = b'\n'.join((parent, label, fail)) + b'\n'
        invalid = (valid[:-1], valid.replace(b'\n', b'\r\r\n'),
                   valid.replace(label, label + SECRET), valid.replace(parent, parent + SECRET),
                   valid.replace(label + b'\n', label + b'\nnoise\n'),
                   parent + b'\n' + valid, label + b'\n' + valid,
                   (label + SECRET + b'\n') + valid,
                   (parent + SECRET + b'\n') + valid,
                   b'FAIL: package-invalid\n' + valid,
                   valid.replace(fail, b'FAIL: status-transport-invalid'),
                   valid.replace(label, b'E2E-PAYLOAD-FETCH-CLASS: made-up'))
        for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                               *((data, False) for data in invalid)):
            with self.subTest(data=data[:100]):
                lines = self.run_filter(data)
                self.assertEqual(parent.decode() in lines, accepted)
                self.assertEqual(label.decode() in lines, accepted)
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))

    def test_payload_diagnostic_only_with_first_adjacent_exact_payload_failure(self):
        for reason in (b'fetch-unavailable', b'nonce-mismatch'):
            diag = b'E2E-PAYLOAD-DIAG: ' + reason
            fail = b'FAIL: payload-invalid'
            valid = diag + b'\n' + fail + b'\n'
            for data, accepted in (
                (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                (diag + b'\n', False), (valid[:-1], False),
                (valid.replace(diag, diag + b'\r\r'), False),
                (valid.replace(fail, fail + b'\r\r'), False),
                (valid.replace(diag, diag + SECRET), False),
                (diag + b'\nnoise\n' + fail + b'\n', False),
                (diag + b'\n' + valid, False),
                (b'FAIL: package-invalid\n' + valid, False),
                (diag + b'\nFAIL: status-transport-invalid\n', False),
            ):
                with self.subTest(data=data):
                    lines = self.run_filter(b'private=' + SECRET + b'\n' + data)
                    self.assertEqual(diag.decode() in lines, accepted and reason == b'nonce-mismatch')

    def test_malformed_earlier_payload_prefix_blocks_nonce_pair_under_cap(self):
        later = b''.join(marker + b'\n' for marker in MARKERS[:7])
        nonce = b'E2E-PAYLOAD-DIAG: nonce-mismatch'
        fail = b'FAIL: payload-invalid'
        for earlier in (b'E2E-PAYLOAD-DIAG: malformed-' + SECRET,
                        b'E2E-PAYLOAD-FETCH-CLASS: malformed-' + SECRET):
            with self.subTest(earlier=earlier[:25]):
                lines = self.run_filter(b'private=' + SECRET + b'\n' + earlier + b'\n' +
                                        nonce + b'\n' + fail + b'\n' + later)
                self.assertNotIn(nonce.decode(), lines)
                self.assertIn(fail.decode(), lines)
                self.assertLessEqual(len(lines), 8)
                self.assertNotIn(SECRET.decode(), '\n'.join(lines))
                self.assertNotIn('malformed-', '\n'.join(lines))

    def test_stage_and_payload_diagnostic_are_independent_excerpt_records(self):
        lines = self.run_filter(b'UPGRADE-STAGE: baseline-p2p\n'
                                b'E2E-PAYLOAD-DIAG: nonce-mismatch\n'
                                b'FAIL: payload-invalid\n')
        self.assertEqual(lines, ['UPGRADE-STAGE: baseline-p2p',
                                 'E2E-PAYLOAD-DIAG: nonce-mismatch', 'FAIL: payload-invalid'])

    def test_control_subcategory_only_in_first_exact_four_record_chain(self):
        subtype = b'E2E-CONTROL-SUBCATEGORY: daemon-state-idle'
        category = b'E2E-JSON-CATEGORY: control-field-or-state'
        diag = b'E2E-VERSION-DIAG: schema-rejected'
        fail = b'FAIL: status-versions-invalid'
        valid = b'\n'.join((subtype, category, diag, fail)) + b'\n'
        invalid = (valid[:-1], valid.replace(subtype, subtype + b'\r\r'),
                   valid.replace(category, category + b'\r\r'),
                   valid.replace(diag, diag + b'\r\r'),
                   valid.replace(fail, fail + b'\r\r'),
                   valid.replace(subtype, subtype + SECRET),
                   valid.replace(category, b'E2E-JSON-CATEGORY: peer-field-or-state'),
                   valid.replace(diag, b'E2E-VERSION-DIAG: read-failed'),
                   subtype + b'\n' + valid,
                   subtype + SECRET + b'\n' + valid,
                   b'\n'.join((category, diag, fail)) + b'\n',
                   b'FAIL: package-invalid\n' + valid)
        from guest_status_json import ControlSubcategory
        for member in ControlSubcategory:
            candidate = b'E2E-CONTROL-SUBCATEGORY: ' + member.value.encode()
            for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                                   *((item, False) for item in invalid)):
                data = data.replace(subtype, candidate)
                with self.subTest(data=data[:60]):
                    lines = self.run_filter(data)
                    self.assertEqual(candidate.decode() in lines, accepted)
                    self.assertEqual(category.decode() in lines, accepted)
        lines = self.run_filter(valid.replace(subtype, b'E2E-CONTROL-SUBCATEGORY: daemon-state-not-connected'))
        self.assertNotIn(category.decode(), lines)
        self.assertNotIn(subtype.decode(), lines)

    def test_json_category_only_in_exact_first_schema_chain(self):
        category = b'E2E-JSON-CATEGORY: peer-field-or-state'
        diag = b'E2E-VERSION-DIAG: schema-rejected'
        fail = b'FAIL: status-versions-invalid'
        valid = b'\n'.join((category, diag, fail)) + b'\n'
        for data, accepted in ((valid, True), (valid.replace(b'\n', b'\r\n'), True),
                               (valid[:-1], False), (valid.replace(category, category + b'\r\r'), False),
                               (valid.replace(diag, diag + b'\r\r'), False),
                               (valid.replace(fail, fail + b'\r\r'), False),
                               (valid.replace(category, category + SECRET), False),
                               (valid.replace(diag, b'E2E-VERSION-DIAG: read-failed'), False),
                               (category + b'\nnoise\n' + diag + b'\n' + fail + b'\n', False),
                               (category + b'\n' + valid, False),
                               (b'FAIL: package-invalid\n' + valid, False)):
            with self.subTest(data=data):
                self.assertEqual(category.decode() in self.run_filter(data), accepted)

    def test_version_diagnostics_only_pair_with_first_exact_adjacent_failure(self):
        failure = b'FAIL: status-versions-invalid'
        for reason in (b'read-failed', b'schema-rejected', b'version-mismatch', b'link-not-connected',
                       b'daemon-connecting'):
            marker = b'E2E-VERSION-DIAG: ' + reason
            valid = marker + b'\n' + failure + b'\n'
            for data, accepted in (
                (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                (marker + b'\n', False),
                (marker + b'\nnoise\n' + failure + b'\n', False),
                (b'FAIL: package-invalid\n' + valid, False),
                (marker + b'\nFAIL: status-transport-invalid\n', False),
                (marker + b'\nVERSION-UPGRADE-PASS\n' + failure + b'\n', False),
                (marker + b'\n' + marker + b'\n' + failure + b'\n', False),
                (valid + marker + b'\n' + failure + b'\n', True),
                (valid[:-1], False),
                (valid.replace(marker, marker + b'\r\r'), False),
                (valid.replace(failure, failure + b'\r\r'), False),
                (valid.replace(marker, marker + SECRET), False),
                (valid.replace(marker, b'prefix' + marker), False),
                (valid.replace(marker, marker + b'\x00'), False),
            ):
                with self.subTest(data=data):
                    self.assertEqual(marker.decode() in self.run_filter(b'private=' + SECRET + b'\n' + data), accepted)

    def run_filter(self, data: bytes) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'serial'
            log.write_bytes(data)
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True, check=True)
        self.assertNotIn(SECRET.decode(), result.stdout + result.stderr)
        self.assertEqual(result.stderr, '')
        return result.stdout.splitlines()

    def test_all_marker_families_require_exact_complete_records(self):
        for marker in MARKERS:
            with self.subTest(marker=marker):
                self.assertEqual(self.run_filter(marker + b'\n'), [marker.decode()])
                self.assertEqual(self.run_filter(marker + b'\r\n'), [marker.decode()])
                for invalid in (marker, marker + b'\r', marker + SECRET + b'\n',
                                marker + b'\r\r\n', marker + b'\r' + SECRET + b'\n',
                                SECRET + b' ' + marker + b'\n',
                                b'OpenWrt console: ' + marker + b'\n',
                                b'\x00' + marker + b'\n',
                                b'\v' + marker + b'\n'):
                    with self.subTest(invalid=invalid):
                        self.assertEqual(self.run_filter(invalid),
                                         ['guest failed without a recognized safe marker'])

    def test_order_and_last_eight_are_complete_allowlisted_records_only(self):
        data = (b'secret=' + SECRET + b'\n' + MARKERS[0] + b'\r\n' + MARKERS[1] + b'\n'
                + MARKERS[2] + b'\n' + MARKERS[3] + b'\n' + MARKERS[4] + b'\n'
                + MARKERS[5] + b'\n' + MARKERS[6] + b'\n'
                + MARKERS[0] + b'\n' + MARKERS[1] + b'\n' + MARKERS[2])
        self.assertEqual(self.run_filter(data), [marker.decode() for marker in
                                                (MARKERS[0], MARKERS[1], MARKERS[2],
                                                 MARKERS[3], MARKERS[4], MARKERS[5],
                                                 MARKERS[6], MARKERS[0], MARKERS[1])][-8:])

    def test_outside_section_filter_requires_first_terminal_paired_failure(self):
        for phase in ('pre', 'post'):
            diag = ('E2E-TRANSPORT-DIAG: ' + phase + '-parser-rejected').encode()
            category = ('E2E-PARSER-CATEGORY: ' + phase + '-outside-section').encode()
            section = ('E2E-OUTSIDE-SECTION: ' + phase + '-events').encode()
            fail = b'FAIL: status-transport-invalid'
            valid = b'\n'.join((diag, category, section, fail)) + b'\n'
            for data, expected in (
                (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                (section + b'\n', False),
                (valid.replace(diag, b'E2E-TRANSPORT-DIAG: pre-target-missing'), False),
                (valid.replace(category, b'E2E-PARSER-CATEGORY: pre-peer-field'), False),
                (valid.replace(section, section + b'\r\r'), False),
                (valid.replace(section, section + SECRET), False),
                (valid.replace(section, b'prefix' + section), False),
                (valid.replace(section, section + b'\x00'), False),
                (valid.replace(section + b'\n', section + b'\nnoise\n'), False),
                (b'FAIL: package-invalid\n' + valid, False),
                (valid[:-1], False),
            ):
                with self.subTest(phase=phase, data=data):
                    result = self.run_filter(b'password=' + SECRET + b'\n' + data)
                    self.assertEqual(section.decode() in result, expected)

    def test_ssh_filter_requires_phase_paired_terminal_failure(self):
        for phase in ('pre', 'post'):
            diag = ('E2E-TRANSPORT-DIAG: ' + phase + '-parser-rejected').encode()
            category = ('E2E-PARSER-CATEGORY: ' + phase + '-outside-section').encode()
            section = ('E2E-OUTSIDE-SECTION: ' + phase + '-ssh').encode()
            for shape in ('ssh-entry-shape', 'ssh-continuation-shape', 'ssh-transition-unknown'):
                marker = ('E2E-SSH-REJECTION: ' + phase + '-' + shape).encode()
                valid = b'\n'.join((diag, category, section, marker,
                                    b'FAIL: status-transport-invalid')) + b'\n'
                for data, expected in (
                    (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                    (valid.replace(marker, marker + SECRET), False),
                    (valid.replace(marker, marker + b'\r\r'), False),
                    (valid.replace(section, b'E2E-OUTSIDE-SECTION: ' + phase.encode() + b'-events'), False),
                    (valid.replace(diag, b'E2E-TRANSPORT-DIAG: pre-target-missing'), False),
                    (valid.replace(marker + b'\n', marker + b'\nnoise\n'), False),
                    (b'FAIL: package-invalid\n' + valid, False),
                    (valid[:-1], False),
                ):
                    with self.subTest(phase=phase, shape=shape, data=data):
                        result = self.run_filter(b'password=' + SECRET + b'\n' + data)
                        self.assertEqual(marker.decode() in result, expected)

    def test_ssh_line_class_filter_requires_unknown_transition_and_first_failure(self):
        for phase in ('pre', 'post'):
            prefix = (f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                      f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                      f'E2E-OUTSIDE-SECTION: {phase}-ssh\n'
                      f'E2E-SSH-REJECTION: {phase}-ssh-transition-unknown\n').encode()
            for kind in ('public-label-missing-separator', 'other-colon-line', 'noncolon-line'):
                marker = f'E2E-SSH-LINE-CLASS: {phase}-{kind}'.encode()
                valid = prefix + marker + b'\nFAIL: status-transport-invalid\n'
                for data, accepted in (
                    (valid, True), (valid.replace(b'\n', b'\r\n'), True),
                    (valid.replace(marker, marker + SECRET), False),
                    (valid.replace(marker, marker + b'\r\r'), False),
                    (valid.replace(marker, marker + b'\x00'), False),
                    (valid.replace(marker, marker.replace(phase.encode(), b'post' if phase == 'pre' else b'pre')), False),
                    (valid.replace(b'ssh-transition-unknown', b'ssh-entry-shape'), False),
                    (valid.replace(marker + b'\n', marker + b'\nnoise\n'), False),
                    (b'FAIL: unknown\n' + valid, False),
                    (valid[:-1], False),
                ):
                    with self.subTest(phase=phase, kind=kind, data=data):
                        result = self.run_filter(b'password=' + SECRET + b'\n' + data)
                        self.assertEqual(marker.decode() in result, accepted)
                        self.assertNotIn(SECRET.decode(), '\n'.join(result))


if __name__ == '__main__':
    unittest.main()
