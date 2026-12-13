"""Behavioral contract for fresh, target-specific overlay nonce proofs."""
import contextlib
import io
import unittest
from typing import cast
from urllib.parse import urlsplit

from guest_checks import GuestFailure
from guest_proof import Transport, prove_nonce
from test_guest_checks import full_detail_status

SECRET = 'SYNTHETIC_SECRET_DO_NOT_LOG'
PEER = '100.99.1.3'
NONCE = 'fresh-proof-nonce-7'
PATH = '/proof/fresh-7'
WARMUP = '/warmup-nonce'


def status(target='P2P', other='Relayed', peer_ip=PEER):
    return ('Peers detail:\n other.example.invalid:\n  NetBird IP: 100.99.1.4\n'
            '  Status: Connected -- detail --\n  Connection type: ' + other + '\n'
            ' reference.example.invalid:\n  NetBird IP: ' + peer_ip + '/16\n'
            '  Status: Connected -- detail --\n  Connection type: ' + target + '\n'
            'OS: linux/amd64\nManagement: Connected\nSignal: Connected\n')

def upstream_idle(other='Idle'):
    raw = status(target='-', other='-' if other == 'Idle' else other)
    return raw.replace('Status: Connected -- detail --\n  Connection type: -',
                       'Status: Idle\n  Connection type: -')


class Runner:
    """External guest I/O boundary: record the actual ordering and path."""
    def __init__(self, statuses, payload=NONCE, warmup=SECRET):
        self.statuses = iter(statuses)
        self.payload = payload
        self.warmup = warmup
        self.events = []

    def status(self):
        self.events.append('status')
        return next(self.statuses)

    def fetch(self, path):
        self.events.append(('fetch', path))
        return self.warmup if path == WARMUP else self.payload

    def sleep(self, seconds):
        self.events.append(('sleep', seconds))


class ProofTests(unittest.TestCase):
    def prove(self, runner, transport=Transport.P2P, **kwargs):
        return prove_nonce(runner, peer_ip=PEER, path=PATH, expected=NONCE,
                           transport=transport, **kwargs)

    def failure(self, action, code):
        with self.assertRaises(GuestFailure) as caught:
            action()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_terminal_transport_diagnostic_is_fixed_and_phase_specific(self):
        cases = (([upstream_idle()], 'pre-initial-idle'),
                 ([status('Relayed')], 'pre-target-mismatch'),
                 ([status(peer_ip='100.99.1.5')], 'pre-target-missing'),
                 ([status().replace('reference.example.invalid:', 'bad peer:')], 'pre-parser-rejected'),
                 ([RuntimeError(SECRET)], 'pre-status-read-failed'),
                 ([status(), upstream_idle()], 'post-target-idle'),
                 ([status(), status('Relayed')], 'post-target-mismatch'),
                 ([status(), status(peer_ip='100.99.1.5')], 'post-target-missing'),
                 ([status(), status().replace('Status: Connected', 'Status: '+SECRET)], 'post-parser-rejected'),
                 ([status(), RuntimeError(SECRET)], 'post-status-read-failed'))
        for statuses, reason in cases:
            with self.subTest(reason=reason):
                class FailingRunner(Runner):
                    def status(self):
                        value = super().status()
                        if isinstance(value, Exception):
                            raise value
                        return value
                runner = FailingRunner(statuses)
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    self.failure(lambda runner=runner: self.prove(runner, attempts=1), 'status-transport-invalid')
                category = ('E2E-PARSER-CATEGORY: pre-peer-header-metadata\n' if reason == 'pre-parser-rejected'
                            else 'E2E-PARSER-CATEGORY: post-peer-field\n' if reason == 'post-parser-rejected' else '')
                self.assertEqual(output.getvalue(), 'E2E-TRANSPORT-DIAG: ' + reason + '\n' + category)
                self.assertNotIn(SECRET, output.getvalue())
                if reason.startswith('pre-'):
                    self.assertNotIn(('fetch', PATH), runner.events)

    def test_initial_idle_is_recorded_if_later_polls_remain_idle(self):
        runner = Runner([upstream_idle(), upstream_idle(), upstream_idle()])
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.failure(lambda: self.prove(runner, attempts=3), 'status-transport-invalid')
        self.assertEqual(output.getvalue(), 'E2E-TRANSPORT-DIAG: pre-initial-idle\n')
        self.assertEqual(runner.events.count(('fetch', WARMUP)), 1)
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_parser_category_is_only_from_terminal_observation(self):
        invalid = status().replace('Connection type: P2P', 'Connection type: ' + SECRET)
        runner = Runner([invalid, status('Relayed')])
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.failure(lambda: self.prove(runner, attempts=2), 'status-transport-invalid')
        self.assertEqual(output.getvalue(), 'E2E-TRANSPORT-DIAG: pre-target-mismatch\n')
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_all_parser_enum_codes_have_fixed_filter_allowlist_parity(self):
        import importlib.util
        from pathlib import Path
        from guest_checks import ParserRejection
        spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        expected = {'E2E-PARSER-CATEGORY: ' + phase + '-' + category.value
                    for phase in ('pre', 'post') for category in ParserRejection}
        self.assertEqual(module.PARSER_CATEGORIES, expected)

    def test_combining_mark_network_routes_preserve_fresh_target_nonce_proof(self):
        for transport in (Transport.P2P, Transport.Relayed):
            sample = full_detail_status(transport.value).replace(
                'Networks: 10.10.0.0/24', 'Networks: *.हिंदी.भारत, example.com')
            runner = Runner([sample, sample])
            self.prove(runner, transport=transport, attempts=1)
            self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])
            self.failure(lambda sample=sample, transport=transport:
                         self.prove(Runner([sample, sample], payload='wrong-nonce'),
                                    transport=transport, attempts=1), 'payload-invalid')
            for position in ('before', 'after'):
                with self.subTest(transport=transport, position=position):
                    wrong_peer = sample.replace('NetBird IP: 100.99.1.3/16',
                                                'NetBird IP: 100.99.1.9/16')
                    statuses = ([wrong_peer, sample] if position == 'before' else
                                [sample, wrong_peer])
                    self.failure(lambda statuses=statuses, transport=transport:
                                 self.prove(Runner(statuses), transport=transport, attempts=1),
                                 'status-transport-invalid')
                    bad = sample.replace('Networks: *.हिंदी.भारत, example.com',
                                         'Networks: *.हिंदी.भारत,example.com')
                    statuses = [bad, sample] if position == 'before' else [sample, bad]
                    self.failure(lambda statuses=statuses, transport=transport:
                                 self.prove(Runner(statuses), transport=transport, attempts=1),
                                 'status-transport-invalid')

    def test_terminal_outside_label_is_fixed_and_not_stale(self):
        bad = status() + 'OS: ' + SECRET + '=\n'
        network_bad = full_detail_status('P2P').replace(
            'Networks: 10.10.0.0/24', 'Networks: ' + SECRET + '=')
        network_no_space = full_detail_status('P2P').replace(
            'Networks: 10.10.0.0/24', 'Networks: हिंदी.भारत,example.com')
        for statuses, expected in (([bad], 'pre-os'),
                                   ([status(), bad], 'post-os'),
                                   ([bad, status('Relayed')], None),
                                   ([network_bad], 'pre-networks'),
                                   ([status(), network_bad], 'post-networks'),
                                   ([network_bad, status('Relayed')], None),
                                   ([network_no_space], 'pre-networks'),
                                   ([status(), network_no_space], 'post-networks')):
            runner = Runner(statuses)
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                self.failure(lambda: self.prove(runner, attempts=2 if expected is None else 1),
                             'status-transport-invalid')
            markers = [line for line in output.getvalue().splitlines()
                       if line.startswith('E2E-OUTSIDE-LABEL: ')]
            self.assertEqual(markers, ['E2E-OUTSIDE-LABEL: ' + expected] if expected else [])
            self.assertNotIn(SECRET, output.getvalue())

    def test_terminal_outside_section_is_fixed_phase_paired_and_not_stale(self):
        bad = full_detail_status('P2P').replace(
            '  [stun:relay.example.invalid:3478] is Available', '  malformed ' + SECRET)
        for statuses, expected in (([bad], 'pre-relays'),
                                   ([status(), bad], 'post-relays'),
                                   ([bad, status('Relayed')], None)):
            output = io.StringIO()
            with contextlib.redirect_stderr(output):
                self.failure(lambda: self.prove(Runner(statuses), attempts=2 if expected is None else 1),
                             'status-transport-invalid')
            markers = [line for line in output.getvalue().splitlines()
                       if line.startswith('E2E-OUTSIDE-SECTION: ')]
            self.assertEqual(markers, ['E2E-OUTSIDE-SECTION: ' + expected] if expected else [])
            self.assertNotIn(SECRET, output.getvalue())

    def test_outside_section_allowlist_parity(self):
        import importlib.util
        from pathlib import Path
        from guest_checks import OutsideSection
        from host_scenario import _outside_sections
        spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.OUTSIDE_SECTIONS,
                         {'E2E-OUTSIDE-SECTION: ' + phase + '-' + section.value
                          for phase in ('pre', 'post') for section in OutsideSection})
        self.assertEqual(_outside_sections(), {entry.encode('ascii') for entry in module.OUTSIDE_SECTIONS})

    def test_ssh_rejection_allowlist_parity(self):
        import importlib.util
        from pathlib import Path
        from guest_checks import SSHRejection
        from host_scenario import _ssh_rejections
        spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        expected = {'E2E-SSH-REJECTION: ' + phase + '-' + shape.value
                    for phase in ('pre', 'post') for shape in SSHRejection}
        self.assertEqual(module.SSH_REJECTIONS, expected)
        self.assertEqual(_ssh_rejections(), {marker.encode('ascii') for marker in expected})

    def test_outside_label_filter_allowlist_matches_closed_guest_enum(self):
        import importlib.util
        from pathlib import Path
        from guest_checks import OutsideFieldLabel
        spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        expected = {'E2E-OUTSIDE-LABEL: ' + phase + '-' + label.value
                    for phase in ('pre', 'post') for label in OutsideFieldLabel}
        self.assertEqual(module.OUTSIDE_LABELS, expected)

    def test_idle_warmup_is_discarded_before_fresh_p2p_proof(self):
        runner = Runner([upstream_idle(), status('P2P'), status('P2P')])
        self.prove(runner)
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_upstream_idle_warms_only_first_exact_target_before_p2p_and_relay(self):
        for kind in (Transport.P2P, Transport.Relayed):
            for newline in ('\n', '\r\n'):
                with self.subTest(kind=kind, newline=repr(newline)):
                    runner = Runner([upstream_idle().replace('\n', newline), status(kind.value),
                                     status(kind.value)], warmup=NONCE)
                    self.prove(runner, kind)
                    self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                                     ('fetch', PATH), 'status'])

    def test_upstream_full_detail_requires_new_target_transport_on_both_sides_of_nonce(self):
        for kind in (Transport.P2P, Transport.Relayed):
            for newline in ('\n', '\r\n'):
                with self.subTest(kind=kind, newline=repr(newline)):
                    runner = Runner([full_detail_status('Idle').replace('\n', newline),
                                     full_detail_status(kind.value).replace('\n', newline),
                                     full_detail_status(kind.value).replace('\n', newline)],
                                    warmup=NONCE)
                    self.prove(runner, kind)
                    self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                                     ('fetch', PATH), 'status'])

    def test_cidr_ipv6_status_preserves_warmup_and_both_transport_boundaries(self):
        def with_cidr(kind):
            return full_detail_status(kind).replace('NetBird IPv6: fd00::2',
                                                    'NetBird IPv6: fd00:1234::1/64')
        for kind in (Transport.P2P, Transport.Relayed):
            for newline in ('\n', '\r\n'):
                with self.subTest(kind=kind, newline=repr(newline)):
                    runner = Runner([with_cidr('Idle').replace('\n', newline),
                                     with_cidr(kind.value).replace('\n', newline),
                                     with_cidr(kind.value).replace('\n', newline)], warmup=NONCE)
                    self.prove(runner, kind)
                    self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                                     ('fetch', PATH), 'status'])

    def test_invalid_outer_ipv6_cannot_warm_or_certify_nonce(self):
        bad = full_detail_status('Idle').replace('NetBird IPv6: fd00::2',
                                                 'NetBird IPv6: fd00::2/129')
        runner = Runner([bad], warmup=NONCE)
        self.failure(lambda: self.prove(runner, attempts=1), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status'])
        for kind in (Transport.P2P, Transport.Relayed):
            runner = Runner([full_detail_status(kind.value),
                             full_detail_status(kind.value).replace(
                                 'NetBird IPv6: fd00::2', 'NetBird IPv6: fd00::2/129')])
            self.failure(lambda runner=runner, kind=kind: self.prove(runner, kind),
                         'status-transport-invalid')
            self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_available_nameserver_reason_does_not_replace_transport_proof(self):
        def with_reason(kind):
            return full_detail_status(kind).replace(
                '  [192.0.2.53:53] for [.] is Available',
                '  [192.0.2.53:53] for [.] is Available, reason: synthetic DNS warning')
        for kind in (Transport.P2P, Transport.Relayed):
            with self.subTest(kind=kind):
                runner = Runner([with_reason('Idle'), with_reason(kind.value),
                                 with_reason(kind.value)], warmup=NONCE)
                self.prove(runner, kind)
                self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                                 ('fetch', PATH), 'status'])

    def test_other_peer_idle_does_not_warm_target(self):
        runner = Runner([status(target='P2P', other='-').replace(
            'Status: Connected -- detail --\n  Connection type: -',
            'Status: Idle\n  Connection type: -'), status()])
        self.prove(runner)
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_idle_only_on_wrong_peer_cannot_warm_or_fetch_proof(self):
        runner = Runner([upstream_idle().replace('100.99.1.3/16', '100.99.1.5/16')])
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.failure(lambda: self.prove(runner, attempts=1), 'status-transport-invalid')
        self.assertEqual(output.getvalue(), 'E2E-TRANSPORT-DIAG: pre-target-missing\n')
        self.assertEqual(runner.events, ['status'])

    def test_malformed_idle_cannot_trigger_warmup(self):
        for bad in (upstream_idle().replace('reference.example.invalid:', 'bad peer:'),
                    upstream_idle().replace('Connection type: -', 'Connection type: -\n  Connection type: -'),
                    upstream_idle().replace('Status: Idle', 'Status: Unknown'),
                    upstream_idle().replace('reference.example.invalid:', 'reference malformed'),
                    upstream_idle() + 'Management: Disconnected\n',
                    upstream_idle().replace('Status: Idle', 'Status: Idle\x00')):
            with self.subTest(bad=bad):
                runner = Runner([bad], warmup=SECRET)
                self.failure(lambda runner=runner: self.prove(runner, attempts=1), 'status-transport-invalid')
                self.assertEqual(runner.events, ['status'])

    def test_ssh_shape_diagnostic_pairs_with_pre_and_post_transport_failure(self):
        invalid = full_detail_status('P2P').replace(
            'SSH Server: Disabled', 'SSH Server: Enabled\n  [[2001:db8::1]:22] session-id')
        for phase, statuses, events in (
            ('pre', [invalid], ['status']),
            ('post', [status(), invalid], ['status', ('fetch', PATH), 'status']),
        ):
            for newline in ('\n', '\r\n'):
                with self.subTest(phase=phase, newline=repr(newline)):
                    runner = Runner([s.replace('\n', newline) for s in statuses])
                    output = io.StringIO()
                    with contextlib.redirect_stderr(output):
                        self.failure(lambda: self.prove(runner, attempts=1), 'status-transport-invalid')
                    self.assertEqual(output.getvalue(),
                                     f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                                     f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                                     f'E2E-OUTSIDE-SECTION: {phase}-ssh\n'
                                     f'E2E-SSH-REJECTION: {phase}-ssh-entry-shape\n')
                    self.assertEqual(runner.events, events)

    def test_ambiguous_ssh_indent_omits_shape_but_preserves_phase_and_failure(self):
        for line, shape in (('  malformed ' + SECRET, None),
                            ('   [malformed ' + SECRET, None),
                            ('Unknown: ' + SECRET, 'ssh-transition-unknown')):
            invalid = full_detail_status('P2P').replace(
                'SSH Server: Disabled', 'SSH Server: Enabled\n' + line)
            for phase, statuses, events in (
                ('pre', [invalid], ['status']),
                ('post', [status(), invalid], ['status', ('fetch', PATH), 'status']),
            ):
                for newline in ('\n', '\r\n'):
                    with self.subTest(line=line, phase=phase, newline=repr(newline)):
                        runner = Runner([s.replace('\n', newline) for s in statuses])
                        output = io.StringIO()
                        with contextlib.redirect_stderr(output):
                            self.failure(lambda: self.prove(runner, attempts=1),
                                         'status-transport-invalid')
                        expected = (f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                                    f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                                    f'E2E-OUTSIDE-SECTION: {phase}-ssh\n')
                        if shape is not None:
                            expected += f'E2E-SSH-REJECTION: {phase}-{shape}\n'
                            if shape == 'ssh-transition-unknown':
                                expected += f'E2E-SSH-LINE-CLASS: {phase}-other-colon-line\n'
                        self.assertEqual(output.getvalue(), expected)
                        self.assertNotIn(SECRET, output.getvalue())
                        self.assertEqual(runner.events, events)

    def test_unknown_ssh_transition_emits_only_closed_phase_paired_class(self):
        for line, kind in (('Networks:' + SECRET, 'public-label-missing-separator'),
                           ('Profile:' + SECRET, 'public-label-missing-separator'),
                           ('Private: ' + SECRET, 'other-colon-line'),
                           ('command ' + SECRET, 'noncolon-line')):
            invalid = full_detail_status('P2P').replace(
                'SSH Server: Disabled', 'SSH Server: Enabled\n' + line)
            for phase, statuses, events in (
                ('pre', [invalid], ['status']),
                ('post', [status(), invalid], ['status', ('fetch', PATH), 'status']),
            ):
                runner = Runner(statuses)
                output = io.StringIO()
                with contextlib.redirect_stderr(output):
                    self.failure(lambda: self.prove(runner, attempts=1), 'status-transport-invalid')
                self.assertEqual(output.getvalue(),
                                 f'E2E-TRANSPORT-DIAG: {phase}-parser-rejected\n'
                                 f'E2E-PARSER-CATEGORY: {phase}-outside-section\n'
                                 f'E2E-OUTSIDE-SECTION: {phase}-ssh\n'
                                 f'E2E-SSH-REJECTION: {phase}-ssh-transition-unknown\n'
                                 f'E2E-SSH-LINE-CLASS: {phase}-{kind}\n')
                self.assertEqual(runner.events, events)
                self.assertNotIn(SECRET, output.getvalue())

    def test_idle_warmup_is_discarded_before_fresh_relay_proof(self):
        runner = Runner([upstream_idle(), status('Relayed'), status('Relayed')],
                        warmup=NONCE)
        self.prove(runner, Transport.Relayed)
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_warmup_cannot_stand_in_for_missing_proof(self):
        runner = Runner([upstream_idle(), status(), status()], payload='', warmup=NONCE)
        self.failure(lambda: self.prove(runner), 'payload-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_invalid_peer_ip_is_fixed_failure_before_any_io(self):
        for peer_ip in (123, None, SECRET, PEER + SECRET):
            with self.subTest(peer_ip=peer_ip):
                runner = Runner([status(), status()])
                self.failure(lambda: prove_nonce(runner, peer_ip=cast(str, peer_ip), path=PATH,
                                                 expected=NONCE, transport=Transport.P2P),
                             'status-transport-invalid')
                self.assertEqual(runner.events, [])

    def test_wrong_peer_never_receives_proof_request(self):
        runner = Runner([status(peer_ip='100.99.1.5')] * 3)
        self.failure(lambda: self.prove(runner, attempts=3), 'status-transport-invalid')
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_wrong_transport_before_fetch_never_receives_proof_request(self):
        runner = Runner([status('Relayed')] * 3)
        self.failure(lambda: self.prove(runner, attempts=3), 'status-transport-invalid')
        self.assertNotIn(('fetch', PATH), runner.events)
        self.assertEqual(runner.events.count('status'), 3)

    def test_wrong_transport_after_fetch_cannot_be_attributed_to_p2p(self):
        runner = Runner([status('P2P'), status('Relayed')])
        self.failure(lambda: self.prove(runner), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_wrong_transport_after_fetch_cannot_be_attributed_to_relay(self):
        runner = Runner([status('Relayed'), status('P2P')])
        self.failure(lambda: self.prove(runner, Transport.Relayed), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_later_idle_after_wrong_transport_does_not_trigger_warmup(self):
        runner = Runner([status('Relayed'), upstream_idle(), status('P2P'), status('P2P')])
        self.prove(runner, attempts=3)
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status',
                                         ('sleep', 1), 'status', ('fetch', PATH), 'status'])
        self.assertNotIn(('fetch', WARMUP), runner.events)

    def test_idle_after_proof_fetch_fails_instead_of_warming_up(self):
        runner = Runner([status('P2P'), upstream_idle()])
        self.failure(lambda: self.prove(runner), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_payload_mismatch_fails_without_exposing_response(self):
        runner = Runner([status(), status()], payload=SECRET)
        self.failure(lambda: self.prove(runner), 'payload-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_proof_path_and_expected_payload_must_be_distinct_from_warmup(self):
        for path, expected in ((WARMUP, NONCE), (PATH, ''), ('', NONCE)):
            with self.subTest(path=path, expected=expected):
                runner = Runner([])
                self.failure(lambda: prove_nonce(runner, peer_ip=PEER, path=path,
                                                 expected=expected, transport=Transport.P2P),
                             'payload-invalid')
                self.assertEqual(runner.events, [])

    def test_fragment_alias_cannot_fetch_warmup_as_proof(self):
        class URLRunner(Runner):
            def fetch(self, path):
                # URL clients do not transmit the fragment to the HTTP server.
                self.events.append(('http-path', urlsplit('http://100.99.1.3:18080' + path).path))
                return NONCE
        runner = URLRunner([status(), status()])
        self.assertEqual(urlsplit('http://100.99.1.3:18080' + WARMUP + '#proof').path, WARMUP)
        self.failure(lambda: prove_nonce(runner, peer_ip=PEER, path=WARMUP + '#proof',
                                         expected=NONCE, transport=Transport.P2P),
                     'payload-invalid')
        self.assertEqual(runner.events, [])

    def test_noncanonical_proof_paths_are_rejected_before_io(self):
        invalid = ('/warmup-nonce#proof', '/warmup-nonce?proof', '/warmup-nonce%23proof',
                   '/proof//fresh-7', '/proof/../warmup-nonce', '/./proof', '/proof/',
                   '/Proof/fresh-7', '/proof/fresh_7', '/proof/fresh%2d7',
                   '/proof/fresh-7?x=1', '/proof/fresh-7#x', '/proof/frésh-7',
                   '//proof', '/proof/ fresh-7')
        for path in invalid:
            with self.subTest(path=path):
                runner = Runner([status(), status()])
                self.failure(lambda: prove_nonce(runner, peer_ip=PEER, path=path,
                                                 expected=NONCE, transport=Transport.P2P),
                             'payload-invalid')
                self.assertEqual(runner.events, [])

    def test_canonical_existing_proof_paths_still_work(self):
        for path in ('/p2p-nonce', '/upgrade-p2p-nonce', '/server-relay-nonce', PATH):
            with self.subTest(path=path):
                runner = Runner([status(), status()])
                prove_nonce(runner, peer_ip=PEER, path=path, expected=NONCE,
                            transport=Transport.P2P)
                self.assertEqual(runner.events, ['status', ('fetch', path), 'status'])

    def test_attempts_bound_idle_warmup_and_status_checks(self):
        runner = Runner([upstream_idle()] * 5)
        self.failure(lambda: self.prove(runner, attempts=2), 'status-transport-invalid')
        self.assertEqual(runner.events.count('status'), 2)
        self.assertEqual(runner.events.count(('fetch', WARMUP)), 1)
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_transient_wrong_transport_can_settle_before_proof(self):
        runner = Runner([status('Relayed'), status('P2P'), status('P2P')])
        self.prove(runner, attempts=2)
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status',
                                         ('fetch', PATH), 'status'])

    def test_external_output_and_errors_never_escape_exception(self):
        class BrokenRunner(Runner):
            def fetch(self, path):
                raise RuntimeError(SECRET)
        runner = BrokenRunner([status()])
        self.failure(lambda: self.prove(runner), 'payload-invalid')

    def test_excessive_attempts_fail_closed_without_io(self):
        runner = Runner([])
        self.failure(lambda: self.prove(runner, attempts=31), 'status-transport-invalid')
        self.assertEqual(runner.events, [])

    def test_zero_attempts_fail_closed_without_io(self):
        runner = Runner([])
        self.failure(lambda: self.prove(runner, attempts=0), 'status-transport-invalid')
        self.assertEqual(runner.events, [])


if __name__ == '__main__':
    unittest.main()
