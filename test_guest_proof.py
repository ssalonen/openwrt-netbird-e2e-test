"""Active JSON nonce gate: both transport and version surround the payload."""
import contextlib
import io
import json
import subprocess
import unittest
from typing import cast
from urllib.parse import urlsplit
from unittest.mock import patch

from guest_checks import GuestFailure
from guest_e2e import SystemRunner
from guest_proof import FetchClass, FetchUnavailable, Transport, prove_nonce

SECRET = 'SYNTHETIC_SECRET_DO_NOT_LOG'
PEER = '100.99.1.3'
PATH = '/proof/fresh-7'
NONCE = 'fresh-proof-nonce-7'


def status(target='P2P', *, version='0.82.0', other='Relayed', target_ip=PEER):
    details = [{'netbirdIp': '100.99.1.4', 'status': 'Connected',
                'connectionType': other, 'publicKey': 'other-key', 'fqdn': 'other.example'},
               {'netbirdIp': target_ip, 'status': 'Idle' if target == 'Idle' else 'Connected',
                'connectionType': '-' if target == 'Idle' else target,
                'publicKey': 'target-key', 'fqdn': 'target.example'}]
    return {'cliVersion': version, 'daemonVersion': version, 'daemonStatus': 'Connected',
            'management': {'connected': True}, 'signal': {'connected': True},
            'netbirdIp': '100.99.1.2/16',
            'peers': {'total': 2, 'connected': sum(p['status'] == 'Connected' for p in details),
                      'details': details}}


class Runner:
    def __init__(self, observations, payload=NONCE, warmup=SECRET):
        self.observations = iter(observations)
        self.payload = payload
        self.warmup = warmup
        self.events = []
    def status(self):
        self.events.append('status')
        item = next(self.observations)
        if isinstance(item, Exception):
            raise item
        return item if isinstance(item, bytes) else json.dumps(item).encode()
    def fetch(self, path):
        self.events.append(('fetch', path))
        return self.warmup if path == '/warmup-nonce' else self.payload
    def sleep(self, seconds):
        self.events.append(('sleep', seconds))


class SequenceRunner(Runner):
    """External fetch outcome is scripted; proof/status logic stays real."""
    def __init__(self, observations, outcomes, *, sleep_failure=False):
        super().__init__(observations)
        self.outcomes = iter(outcomes)
        self.sleep_failure = sleep_failure
    def fetch(self, path):
        self.events.append(('fetch', path))
        if path == '/warmup-nonce':
            return SECRET
        item = next(self.outcomes)
        if isinstance(item, Exception):
            raise item
        return item
    def sleep(self, seconds):
        super().sleep(seconds)
        if self.sleep_failure:
            raise RuntimeError(SECRET)


class ProofTests(unittest.TestCase):
    def test_connecting_full_status_cannot_enter_pre_or_post_nonce_proof(self):
        connecting = status()
        connecting['daemonStatus'] = 'Connecting'
        connecting['netbirdIp'] = ''
        connecting['sshServer'] = {'enabled': False, 'sessions': []}
        connecting['private'] = SECRET
        for observations, events in (([connecting], ['status']),
                                     ([status(), connecting], ['status', ('fetch', PATH), 'status'])):
            runner = Runner(observations)
            self.fails(runner)
            self.assertEqual(runner.events, events)

    def test_system_runner_class_reaches_proof_without_secret_or_post_status(self):
        runner = SystemRunner(type('Config', (), {'peer_ip': PEER, 'port': 18080})())
        observations = []
        def pre_status():
            observations.append('status')
            return json.dumps(status()).encode()
        runner.status = pre_status
        output = io.StringIO()
        with patch('guest_e2e.subprocess.run', side_effect=subprocess.CalledProcessError(
                124, 'timeout ' + SECRET, output=SECRET, stderr=SECRET)), \
                contextlib.redirect_stderr(output), self.assertRaises(GuestFailure) as caught:
            self.prove(runner)
        self.assertEqual(observations, ['status'])
        self.assertEqual(output.getvalue(), 'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                         'E2E-PAYLOAD-FETCH-CLASS: wrapper-deadline-possible\n')
        self.assertEqual(caught.exception.code, 'payload-invalid')
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn(SECRET, repr(caught.exception) + output.getvalue())

    def prove(self, runner, transport=Transport.P2P, **kwargs):
        prove_nonce(runner, peer_ip=PEER, path=PATH, expected=NONCE,
                    expected_version='0.82.0', transport=transport, **kwargs)

    def fails(self, runner, code='status-transport-invalid', transport=Transport.P2P, **kwargs):
        output, success = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(output), contextlib.redirect_stdout(success), self.assertRaises(GuestFailure) as caught:
            self.prove(runner, transport, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(SECRET, output.getvalue() + repr(caught.exception))
        self.assertEqual(success.getvalue(), '', 'failed proof must not emit a success marker')
        return output.getvalue()

    def test_network_class_only_retries_with_fresh_pre_and_immediate_post(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        for kind in (Transport.P2P, Transport.Relayed):
            for failures in (1, 2):
                with self.subTest(kind=kind, failures=failures):
                    runner = SequenceRunner([status(kind.value)] * (failures + 2),
                                            [network] * failures + [NONCE])
                    self.prove(runner, kind)
                    self.assertEqual(runner.events,
                        ['status', ('fetch', PATH), ('sleep', 1)] * failures +
                        ['status', ('fetch', PATH), 'status'])

    def test_three_network_failures_exhaust_without_post_or_extra_fetch(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        for kind in (Transport.P2P, Transport.Relayed):
            runner = SequenceRunner([status(kind.value)] * 3, [network] * 3)
            self.assertEqual(self.fails(runner, 'payload-invalid', kind),
                'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                'E2E-PAYLOAD-FETCH-CLASS: fetch-connect-or-timeout-possible\n')
            self.assertEqual(runner.events,
                ['status', ('fetch', PATH), ('sleep', 1)] * 2 + ['status', ('fetch', PATH)])

    def test_network_retry_shares_poll_budget_and_late_idle_warms_once(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        for kind in (Transport.P2P, Transport.Relayed):
            runner = SequenceRunner([status(target_ip='100.99.1.9'), status('Idle'),
                                     status(kind.value), status(kind.value), status(kind.value)],
                                    [network, NONCE])
            self.prove(runner, kind, attempts=4)
            self.assertEqual(runner.events, [
                'status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce'),
                ('sleep', 1), 'status', ('fetch', PATH), ('sleep', 1),
                'status', ('fetch', PATH), 'status'])
            exhausted = SequenceRunner([status(kind.value)] * 2, [network] * 2)
            self.assertEqual(self.fails(exhausted, 'payload-invalid', kind, attempts=2),
                'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                'E2E-PAYLOAD-FETCH-CLASS: fetch-connect-or-timeout-possible\n')
            self.assertEqual(exhausted.events,
                ['status', ('fetch', PATH), ('sleep', 1), 'status', ('fetch', PATH)])

    def test_after_network_failure_bad_pre_status_is_terminal_without_fetch(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        bad_peer = status(target_ip='100.99.1.9')
        malformed_peer = status()
        malformed_peer['peers']['details'][0]['connectionType'] = SECRET
        stale = status()
        stale['daemonVersion'] = '0.84.0'
        for kind in (Transport.P2P, Transport.Relayed):
            opposite = 'Relayed' if kind == Transport.P2P else 'P2P'
            for bad, reason in ((bad_peer, 'pre-target-missing'),
                                (status(opposite), 'pre-target-mismatch'),
                                (malformed_peer, 'pre-parser-rejected'),
                                (stale, 'pre-parser-rejected'),
                                (b'{"private":"' + SECRET.encode() + b'",', 'pre-parser-rejected')):
                with self.subTest(kind=kind, reason=reason, bad=bad):
                    runner = SequenceRunner([status(kind.value), bad], [network])
                    self.assertEqual(self.fails(runner, transport=kind, attempts=2),
                                     'E2E-TRANSPORT-DIAG: ' + reason + '\n')
                    self.assertEqual(runner.events,
                        ['status', ('fetch', PATH), ('sleep', 1), 'status'])

    def test_network_failure_then_idle_never_proves_without_new_target_ready(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        runner = SequenceRunner([status(), status('Idle')], [network, NONCE])
        self.assertEqual(self.fails(runner, attempts=2),
                         'E2E-TRANSPORT-DIAG: pre-target-idle\n')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), ('sleep', 1),
                                         'status', ('fetch', '/warmup-nonce')])

    def test_retry_sleep_error_is_fixed_and_never_fetches_again(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        runner = SequenceRunner([status()], [network], sleep_failure=True)
        self.assertEqual(self.fails(runner, attempts=2),
                         'E2E-TRANSPORT-DIAG: pre-retry-sleep-failed\n')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), ('sleep', 1)])

    def test_other_fetch_classes_never_retry_or_observe_post(self):
        for kind in (Transport.P2P, Transport.Relayed):
            for fetch_class in FetchClass:
                if fetch_class is FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE:
                    continue
                with self.subTest(kind=kind, fetch_class=fetch_class):
                    runner = SequenceRunner([status(kind.value)], [FetchUnavailable(fetch_class)])
                    self.assertEqual(self.fails(runner, 'payload-invalid', kind),
                        'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                        'E2E-PAYLOAD-FETCH-CLASS: ' + fetch_class.value + '\n')
                    self.assertEqual(runner.events, ['status', ('fetch', PATH)])

    def test_successful_fetch_after_failure_requires_post_and_exact_nonce(self):
        network = FetchUnavailable(FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE)
        for payload, post, reason, code in (
                ('', status(), 'E2E-PAYLOAD-DIAG: nonce-mismatch\n', 'payload-invalid'),
                (SECRET, status(), 'E2E-PAYLOAD-DIAG: nonce-mismatch\n', 'payload-invalid'),
                (NONCE, status('Relayed'), 'E2E-TRANSPORT-DIAG: post-target-mismatch\n', 'status-transport-invalid')):
            runner = SequenceRunner([status(), status(), post], [network, payload])
            self.assertEqual(self.fails(runner, code), reason)
            self.assertEqual(runner.events, ['status', ('fetch', PATH), ('sleep', 1),
                                             'status', ('fetch', PATH), 'status'])

    def test_exact_failure_diagnostics_are_phase_bound_without_success_or_extra_fetch(self):
        malformed = b'{"private":"' + SECRET.encode() + b'",'
        no_control = status()
        no_control['signal']['connected'] = False
        no_management = status()
        no_management['management']['connected'] = False
        stale = status()
        stale['cliVersion'] = '0.84.0'
        wrong_peer = status(target_ip='100.99.1.9')
        cases = (
            ('pre-parser-rejected', malformed, ['status']),
            ('pre-parser-rejected', no_control, ['status']),
            ('pre-parser-rejected', no_management, ['status']),
            ('pre-parser-rejected', stale, ['status']),
            ('pre-status-read-failed', RuntimeError(SECRET), ['status']),
            ('pre-target-missing', wrong_peer, ['status']),
            ('pre-target-mismatch', status('Relayed'), ['status']),
            ('post-parser-rejected', malformed, ['status', ('fetch', PATH), 'status']),
            ('post-parser-rejected', no_control, ['status', ('fetch', PATH), 'status']),
            ('post-parser-rejected', no_management, ['status', ('fetch', PATH), 'status']),
            ('post-parser-rejected', stale, ['status', ('fetch', PATH), 'status']),
            ('post-status-read-failed', RuntimeError(SECRET), ['status', ('fetch', PATH), 'status']),
            ('post-target-missing', wrong_peer, ['status', ('fetch', PATH), 'status']),
            ('post-target-mismatch', status('Relayed'), ['status', ('fetch', PATH), 'status']),
            ('post-target-idle', status('Idle'), ['status', ('fetch', PATH), 'status']),
        )
        for reason, bad, events in cases:
            with self.subTest(reason=reason, events=events):
                runner = Runner([bad] if reason.startswith('pre-') else [status(), bad])
                self.assertEqual(self.fails(runner, attempts=1),
                                 'E2E-TRANSPORT-DIAG: ' + reason + '\n')
                self.assertEqual(runner.events, events)

    def test_idle_exhaustion_and_wrong_target_use_exact_fixed_pre_diagnostics(self):
        for frames, reason, events in (
            ([status('Idle')], 'pre-initial-idle', ['status', ('fetch', '/warmup-nonce')]),
            ([status(target_ip='100.99.1.9')], 'pre-target-missing', ['status']),
            ([status('Relayed')], 'pre-target-mismatch', ['status']),
        ):
            runner = Runner(frames)
            self.assertEqual(self.fails(runner, attempts=1),
                             'E2E-TRANSPORT-DIAG: ' + reason + '\n')
            self.assertEqual(runner.events, events)

    def test_idle_only_on_exact_target_discards_one_warmup_for_both_transports(self):
        for kind in (Transport.P2P, Transport.Relayed):
            runner = Runner([status('Idle'), status(kind.value), status(kind.value)])
            self.prove(runner, kind)
            self.assertEqual(runner.events, ['status', ('fetch', '/warmup-nonce'),
                                             ('sleep', 1), 'status', ('fetch', PATH), 'status'])

    def test_late_target_idle_warms_once_then_proves_each_transport(self):
        missing = status(target_ip='100.99.1.9')
        for kind in (Transport.P2P, Transport.Relayed):
            with self.subTest(kind=kind):
                runner = Runner([missing, status('Idle'), status('Idle'),
                                 status(kind.value), status(kind.value)], warmup=SECRET)
                self.prove(runner, kind, attempts=4)
                self.assertEqual(runner.events, [
                    'status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce'),
                    ('sleep', 1), 'status', ('sleep', 1), 'status',
                    ('fetch', PATH), 'status'])

    def test_wrong_peer_and_connecting_before_late_idle_do_not_warm(self):
        connecting = status('Idle')
        connecting['peers']['details'][-1]['status'] = 'Connecting'
        connecting['peers']['details'][-1]['connectionType'] = '-'
        runner = Runner([status(target_ip='100.99.1.9'), connecting,
                         status('Idle'), status(), status()])
        self.prove(runner, attempts=4)
        self.assertEqual(runner.events, [
            'status', ('sleep', 1), 'status', ('sleep', 1), 'status',
            ('fetch', '/warmup-nonce'), ('sleep', 1), 'status',
            ('fetch', PATH), 'status'])

    def test_late_idle_failed_warmup_is_not_evidence_or_repeated(self):
        class BadWarmup(Runner):
            def fetch(self, path):
                self.events.append(('fetch', path))
                if path == '/warmup-nonce':
                    raise RuntimeError(SECRET)
                return self.payload
        runner = BadWarmup([status(target_ip='100.99.1.9'), status('Idle'),
                            status('Idle')], warmup=NONCE)
        self.assertEqual(self.fails(runner, attempts=3),
                         'E2E-TRANSPORT-DIAG: pre-target-idle\n')
        self.assertEqual(runner.events, [
            'status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce'),
            ('sleep', 1), 'status'])

    def test_late_idle_malformed_or_wrong_version_never_warms(self):
        malformed = b'{"private":"' + SECRET.encode() + b'",'
        wrong_version = status('Idle')
        wrong_version['daemonVersion'] = '0.84.0'
        for bad in (malformed, wrong_version):
            with self.subTest(bad=bad):
                runner = Runner([status(target_ip='100.99.1.9'), bad])
                self.assertEqual(self.fails(runner, attempts=3),
                                 'E2E-TRANSPORT-DIAG: pre-parser-rejected\n')
                self.assertEqual(runner.events, ['status', ('sleep', 1), 'status'])

    def test_late_idle_after_wrong_transport_exhausts_thirty_polls_without_proof(self):
        runner = Runner([status('Relayed'), status('Idle')] + [status('Idle')] * 28)
        self.assertEqual(self.fails(runner, attempts=30),
                         'E2E-TRANSPORT-DIAG: pre-target-idle\n')
        self.assertEqual(runner.events,
                         ['status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce')]
                         + [('sleep', 1), 'status'] * 28)

    def test_late_idle_warmup_payload_cannot_replace_missing_proof_nonce(self):
        runner = Runner([status(target_ip='100.99.1.9'), status('Idle'),
                         status('P2P'), status('P2P')],
                        warmup=NONCE, payload=SECRET)
        self.assertEqual(self.fails(runner, code='payload-invalid', attempts=3),
                         'E2E-PAYLOAD-DIAG: nonce-mismatch\n')
        self.assertEqual(runner.events,
                         ['status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce'),
                          ('sleep', 1), 'status', ('fetch', PATH), 'status'])

    def test_malformed_target_idle_shape_never_warms(self):
        bad = status('Idle')
        bad['peers']['details'][-1]['connectionType'] = 'P2P'
        runner = Runner([status(target_ip='100.99.1.9'), bad])
        self.assertEqual(self.fails(runner, attempts=3),
                         'E2E-TRANSPORT-DIAG: pre-parser-rejected\n')
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status'])

    def test_late_idle_sleep_failure_keeps_target_idle_reason(self):
        class BadSleep(Runner):
            def sleep(self, seconds):
                self.events.append(('sleep', seconds))
                if len([event for event in self.events if event == ('sleep', 1)]) == 2:
                    raise RuntimeError(SECRET)
        runner = BadSleep([status(target_ip='100.99.1.9'), status('Idle')])
        self.assertEqual(self.fails(runner, attempts=3),
                         'E2E-TRANSPORT-DIAG: pre-target-idle\n')
        self.assertEqual(runner.events, [
            'status', ('sleep', 1), 'status', ('fetch', '/warmup-nonce'), ('sleep', 1)])

    def test_connected_wrong_peer_and_idle_target_never_borrows_connection(self):
        runner = Runner([status('Idle', other='P2P')])
        self.fails(runner, attempts=1)
        self.assertEqual(runner.events, ['status', ('fetch', '/warmup-nonce')])

    def test_missing_target_never_warms_even_if_other_is_connected(self):
        runner = Runner([status(target_ip='100.99.1.9')] * 2)
        self.fails(runner, attempts=2)
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status'])

    def test_wrong_pre_transport_retries_without_proof_fetch(self):
        runner = Runner([status('Relayed')] * 3)
        self.fails(runner, attempts=3)
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status', ('sleep', 1), 'status'])

    def test_secret_bearing_sleep_error_has_no_exception_context(self):
        class BadSleep(Runner):
            def sleep(self, seconds):
                raise RuntimeError(SECRET)
        runner = BadSleep([status('Relayed')])
        self.fails(runner, attempts=2)
        self.assertEqual(runner.events, ['status'])

    def test_pre_transport_can_settle_but_post_transition_fails_immediately(self):
        for kind, other in ((Transport.P2P, 'Relayed'), (Transport.Relayed, 'P2P')):
            runner = Runner([status(other), status(kind.value), status(other)])
            self.assertEqual(self.fails(runner, transport=kind, attempts=2),
                             'E2E-TRANSPORT-DIAG: post-target-mismatch\n')
            self.assertEqual(runner.events, ['status', ('sleep', 1), 'status', ('fetch', PATH), 'status'])

    def test_invalid_pre_or_post_versions_fail_without_retry_or_success(self):
        for position in (0, 1):
            for field in ('cliVersion', 'daemonVersion'):
                frames = [status(), status()]
                frames[position][field] = '0.84.0'
                runner = Runner(frames)
                self.assertIn('parser-rejected', self.fails(runner))
                self.assertEqual(runner.events, ['status'] if position == 0 else
                                 ['status', ('fetch', PATH), 'status'])

    def test_invalid_controls_json_and_read_error_fail_closed_on_both_boundaries(self):
        malformed = b'{"secret":"' + SECRET.encode() + b'",'
        duplicate = status()
        duplicate['peers']['details'].append(dict(duplicate['peers']['details'][-1]))
        duplicate['peers']['total'] += 1
        duplicate['peers']['connected'] += 1
        unrelated = status()
        unrelated['peers']['details'][0]['connectionType'] = 'BAD-' + SECRET
        missing = status()
        missing['management']['connected'] = False
        for bad in (malformed, RuntimeError(SECRET), duplicate, unrelated, missing):
            for position in (0, 1):
                runner = Runner([bad, status()] if position == 0 else [status(), bad])
                self.fails(runner)
                self.assertEqual(runner.events, ['status'] if position == 0 else
                                 ['status', ('fetch', PATH), 'status'])

    def test_wrong_payload_is_not_success_even_with_both_boundaries(self):
        runner = Runner([status(), status()], payload=SECRET)
        self.assertEqual(self.fails(runner, code='payload-invalid'),
                         'E2E-PAYLOAD-DIAG: nonce-mismatch\n')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_proof_fetch_unavailable_never_observes_post_transport(self):
        for value in (None, RuntimeError(SECRET)):
            class Unavailable(Runner):
                def fetch(self, path):
                    self.events.append(('fetch', path))
                    if isinstance(value, Exception):
                        raise value
                    return value
            for kind in (Transport.P2P, Transport.Relayed):
                runner = Unavailable([status(kind.value)])
                self.assertEqual(self.fails(runner, code='payload-invalid', transport=kind),
                                 'E2E-PAYLOAD-DIAG: fetch-unavailable\n'
                                 'E2E-PAYLOAD-FETCH-CLASS: runner-unavailable\n')
                self.assertEqual(runner.events, ['status', ('fetch', PATH)])

    def test_payload_diagnostic_only_after_valid_post_transport(self):
        for kind in (Transport.P2P, Transport.Relayed):
            runner = Runner([status(kind.value), status(kind.value)], payload=SECRET)
            self.assertEqual(self.fails(runner, code='payload-invalid', transport=kind),
                             'E2E-PAYLOAD-DIAG: nonce-mismatch\n')
            self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])
        runner = Runner([status(), status('Relayed')], payload=SECRET)
        self.assertEqual(self.fails(runner), 'E2E-TRANSPORT-DIAG: post-target-mismatch\n')

    def test_failed_warmup_never_emits_payload_diagnostic(self):
        class BadWarmup(Runner):
            def fetch(self, path):
                self.events.append(('fetch', path))
                if path == '/warmup-nonce':
                    raise RuntimeError(SECRET)
                return self.payload
        runner = BadWarmup([status('Idle')])
        self.assertEqual(self.fails(runner, attempts=1),
                         'E2E-TRANSPORT-DIAG: pre-initial-idle\n')
        self.assertEqual(runner.events, ['status', ('fetch', '/warmup-nonce')])

    def test_invalid_peer_ip_rejected_before_io_with_fixed_failure(self):
        for peer_ip in (None, 42, SECRET, PEER + SECRET, '100.256.1.3',
                        '100.099.1.3', '100.99.1.3/16', '192.0.2.3'):
            with self.subTest(peer_ip=peer_ip):
                runner = Runner([])
                with self.assertRaises(GuestFailure) as caught:
                    prove_nonce(runner, peer_ip=cast(str, peer_ip), path=PATH, expected=NONCE,
                                transport=Transport.P2P, expected_version='0.82.0')
                self.assertEqual(caught.exception.code, 'status-transport-invalid')
                self.assertEqual(runner.events, [])

    def test_noncanonical_paths_and_url_aliases_rejected_before_io(self):
        bad_paths = ('/warmup-nonce', '/warmup-nonce#proof', '/warmup-nonce?proof',
                     '/warmup-nonce%23proof', '/proof//fresh-7', '/proof/../warmup-nonce',
                     '/./proof', '/proof/', '/Proof/fresh-7', '/proof/fresh_7',
                     '/proof/fresh%2d7', '/proof/fresh-7?x=1', '/proof/fresh-7#x',
                     '/proof/frésh-7', '//proof', '/proof/ fresh-7', '', 42)
        self.assertEqual(urlsplit('http://100.99.1.3:18080/warmup-nonce#proof').path,
                         '/warmup-nonce')
        for path in bad_paths:
            with self.subTest(path=path):
                runner = Runner([])
                output = io.StringIO()
                with contextlib.redirect_stderr(output), self.assertRaises(GuestFailure) as caught:
                    prove_nonce(runner, peer_ip=PEER, path=cast(str, path), expected=NONCE,
                                transport=Transport.P2P, expected_version='0.82.0')
                self.assertEqual(caught.exception.code, 'payload-invalid')
                self.assertEqual(runner.events, [])
                self.assertEqual(output.getvalue(), '')

    def test_attempts_and_version_boundaries_rejected_before_io(self):
        for attempts, version in ((0, '0.82.0'), (31, '0.82.0'),
                                  (True, '0.82.0'), (1, 'bad-' + SECRET)):
            runner = Runner([])
            with self.assertRaises(GuestFailure) as caught:
                prove_nonce(runner, peer_ip=PEER, path=PATH, expected=NONCE,
                            transport=Transport.P2P, expected_version=version,
                            attempts=attempts)
            self.assertEqual(caught.exception.code, 'status-transport-invalid')
            self.assertEqual(runner.events, [])

    def test_warmup_payload_never_substitutes_for_proof_and_nonce_must_be_nonempty(self):
        runner = Runner([status('Idle'), status(), status()], payload='', warmup=NONCE)
        self.assertEqual(self.fails(runner, code='payload-invalid', attempts=2),
                         'E2E-PAYLOAD-DIAG: nonce-mismatch\n')
        self.assertEqual(runner.events, ['status', ('fetch', '/warmup-nonce'),
                                         ('sleep', 1), 'status', ('fetch', PATH), 'status'])
        runner = Runner([])
        with self.assertRaises(GuestFailure) as caught:
            prove_nonce(runner, peer_ip=PEER, path=PATH, expected='',
                        transport=Transport.P2P, expected_version='0.82.0')
        self.assertEqual(caught.exception.code, 'payload-invalid')
        self.assertEqual(runner.events, [])

    def test_distinct_canonical_nonce_paths_each_require_own_pre_and_post_status(self):
        for path in ('/p2p-nonce', '/upgrade-p2p-nonce', '/server-relay-nonce', PATH):
            runner = Runner([status(), status()])
            prove_nonce(runner, peer_ip=PEER, path=path, expected=NONCE,
                        transport=Transport.P2P, expected_version='0.82.0')
            self.assertEqual(runner.events, ['status', ('fetch', path), 'status'])


if __name__ == '__main__':
    unittest.main()
