"""Scenario tests against bounded external runner and real private checkpoints."""
import contextlib
import io
import json
import tempfile
import unittest
import subprocess
import sys
from unittest.mock import patch
from pathlib import Path

from guest_checks import GuestFailure
from guest_e2e import GuestConfig, SystemRunner, _versions, _final_version, _ip, run_version_upgrade_guest, main
from guest_proof import FetchClass, FetchUnavailable

class FetchClassTests(unittest.TestCase):
    def test_subprocess_failure_classes_have_no_original_exception_chain(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        failures = ((FileNotFoundError(secret), 'executable-missing'),
                    (subprocess.TimeoutExpired('timeout ' + secret, 10), 'python-deadline'),
                    (subprocess.CalledProcessError(124, 'timeout ' + secret, output=secret), 'wrapper-deadline-possible'),
                    (subprocess.CalledProcessError(127, 'timeout ' + secret, output=secret), 'child-missing-possible'),
                    (UnicodeError(secret), 'decode-or-other'),
                    (OSError(secret), 'decode-or-other'))
        for failure, expected in failures:
            with self.subTest(expected=expected), patch('guest_e2e.subprocess.run', side_effect=failure):
                runner = SystemRunner(type('Config', (), {'peer_ip': '100.64.0.2', 'port': 8080})())
                with self.assertRaises(Exception) as caught:
                    runner.fetch('/p2p-nonce')
                error = caught.exception
                self.assertEqual(error.fetch_class.value, expected)
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn(secret, repr(error) + repr(error.__dict__))

    def test_numeric_exit_codes_only_map_to_fixed_possible_outcomes(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        cases = ((124, 'wrapper-deadline-possible'), (125, 'wrapper-failure-possible'),
                 (126, 'child-uninvokable-possible'), (127, 'child-missing-possible'),
                 (1, 'fetch-generic-possible'), (4, 'fetch-connect-or-timeout-possible'),
                 (8, 'fetch-http-response-possible'), (2, 'other-command-nonzero'),
                 (3, 'other-command-nonzero'), (5, 'other-command-nonzero'),
                 (255, 'other-command-nonzero'), (-9, 'other-command-nonzero'),
                 (0, 'other-command-nonzero'),  # Malformed CalledProcessError, not a success.
                 (True, 'other-command-nonzero'), (False, 'other-command-nonzero'),
                 ('124', 'other-command-nonzero'), (None, 'other-command-nonzero'))
        runner = SystemRunner(type('Config', (), {'peer_ip': '100.64.0.2', 'port': 8080})())
        for code, expected in cases:
            failure = subprocess.CalledProcessError(code, 'timeout ' + secret,
                                                    output=secret, stderr=secret)
            failure.__context__ = ValueError('context-' + secret)
            with self.subTest(code=code), patch('guest_e2e.subprocess.run', side_effect=failure):
                with self.assertRaises(FetchUnavailable) as caught:
                    runner.fetch('/p2p-nonce')
                error = caught.exception
                self.assertIs(type(error.fetch_class), FetchClass)
                self.assertEqual(error.fetch_class.value, expected)
                self.assertEqual(error.args, (expected,))
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn(secret, repr(error) + repr(error.__dict__))

    def test_successful_command_does_not_classify_zero(self):
        runner = SystemRunner(type('Config', (), {'peer_ip': '100.64.0.2', 'port': 8080})())
        completed = subprocess.CompletedProcess(('timeout',), 0, stdout=' nonce \n', stderr=None)
        with patch('guest_e2e.subprocess.run', return_value=completed):
            self.assertEqual(runner.fetch('/p2p-nonce'), 'nonce')

    def test_successful_empty_fetch_is_still_empty_string(self):
        with patch('guest_e2e.subprocess.run', return_value=type('Result', (), {'stdout': '  '})()):
            runner = SystemRunner(type('Config', (), {'peer_ip': '100.64.0.2', 'port': 8080})())
            self.assertEqual(runner.fetch('/p2p-nonce'), '')

STATUS = ('Management: Connected\nSignal: Connected\nPeers detail:\n  peer.example:\n'
          '    NetBird IP: 100.64.0.2\n    Status: Connected\n    Connection type: {kind}\n'
          'Daemon version: {version}\nCLI version: {version}\nNetBird IP: 100.64.0.1\n')

class Runner:
    def __init__(self, root):
        self.root = root
        self.events = []
        self.version = '0.82.0'
        self.kind = 'P2P'
        self.ip = '100.64.0.1'
        self.state = root / 'state'
        self.state.mkdir(exist_ok=True)
        (self.state / 'default.json').write_text(json.dumps({'PrivateKey': 'aGVsbG8=', 'ManagementURL': {'Scheme': 'https', 'Host': 'example.org'}}))
        (self.state / 'profiles.v1').mkdir(exist_ok=True)
        self.db = 'P:netbird\nV:0.82.0-r1\n'
        self.upgrade_version = '0.84.0'
        self.upgrade_release = '1'
        self.available = 100000
        self.waits = set()
        self.relay = None
        self.payload = {'/p2p-nonce':'one', '/relay-nonce':'two', '/upgrade-p2p-nonce':'three',
                        '/upgrade-relay-nonce':'four', '/server-p2p-nonce':'five', '/server-relay-nonce':'six'}
    def status(self):
        return self.status_json()
    def status_json(self):
        self.events.append('status-json')
        return json.dumps({'cliVersion': self.version, 'daemonVersion': self.version,
            'daemonStatus': 'Connected', 'management': {'connected': True},
            'signal': {'connected': True}, 'netbirdIp': self.ip + '/16',
            'peers': {'total': 1, 'connected': 1, 'details': [{
                'netbirdIp': '100.64.0.2', 'status': 'Connected',
                'connectionType': self.kind, 'publicKey': 'peer-public-key',
                'fqdn': 'peer.example'}]}}).encode()
    def fetch(self, path):
        self.events.append('fetch:' + path)
        return self.payload.get(path, '')
    def sleep(self, seconds):
        pass
    def command(self, *argv, input=None, env=None):
        self.events.append(' '.join(argv[:3]))
        if argv[:2] == ('apk', 'add'):
            self.db = f'P:netbird\nV:{self.upgrade_version}-r{self.upgrade_release}\n'
        if argv[:3] == ('/etc/init.d/netbird', 'restart') or argv[:2] == ('netbird', 'up') and self.db.endswith(f'0.84.0-r{self.upgrade_release}\n'):
            self.version = '0.84.0'
        if argv[:2] == ('netbird', 'up') and self.kind == 'Relayed' and 'force-relay' not in self.events:
            self.kind = 'P2P'
        if argv[:2] == ('/etc/init.d/netbird', 'restart'):
            self.kind = 'P2P'
    def checksum(self, path):
        import hashlib
        return hashlib.sha256(path.read_bytes()).hexdigest()
    def installed(self): return self.db
    def free_kib(self): return self.available
    def wait(self, path, attempts):
        self.events.append('wait:' + path.name)
        if path.name not in self.waits: raise GuestFailure('payload-invalid')
    def reboot(self): self.events.append('reboot')
    def force_relay(self, url): self.events.append('force-relay'); self.kind = 'Relayed'; self.relay = object()
    def stop_relay(self):
        if self.relay is None: raise RuntimeError('relay not owned by this process')
        self.events.append('stop-relay'); self.kind = 'P2P'; self.relay = None
    def configure_network(self): self.events.append('network')

class GuestScenarioTests(unittest.TestCase):
    def test_server_proof_stage_literals_match_host_fixed_allowlist(self):
        import ast
        import importlib.util
        source = ast.parse(Path(__file__).with_name('guest_e2e.py').read_text())
        emitted = {node.args[0].value for node in ast.walk(source)
                   if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                   and node.func.id == 'print' and node.args
                   and isinstance(node.args[0], ast.Constant)
                   and isinstance(node.args[0].value, str)
                   and node.args[0].value.startswith('UPGRADE-STAGE: server-')}
        expected = {'UPGRADE-STAGE: server-p2p-proof', 'UPGRADE-STAGE: server-relay-proof'}
        spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(emitted, expected)
        self.assertEqual({stage for stage in module.STAGES if stage.startswith('UPGRADE-STAGE: server-')},
                         emitted)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name, value in {'management-url':'https://example.org','peer-ip':'100.64.0.2',
                            'payload-port':'8080','setup-key':'secret-token','baseline-version':'0.82.0',
                            'baseline-release':'1','candidate-version':'0.84.0','candidate-release':'1',
                            'p2p-nonce':'one','relay-nonce':'two','upgrade-p2p-nonce':'three',
                            'upgrade-relay-nonce':'four','server-p2p-nonce':'five','server-relay-nonce':'six'}.items():
            (self.root / name).write_text(value + '\n')
        self.runner = Runner(self.root)
        (self.root / 'version-upgrade').touch()
        (self.root / 'upgrade-netbird.apk').write_bytes(b'apk')
        self.config = GuestConfig.from_share(self.root, disk=self.root / 'disk', state=self.runner.state, certs=self.root / 'certs')
    def markers(self, fn):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            try: fn()
            except GuestFailure: pass  # Host has not yet released this phase.
        return output.getvalue().splitlines()
    def test_historical_version_share_cli_preserves_staged_proofs_and_identity(self):
        # The share matches HostFixture._acquire: version marker, APK, four
        # version/release files and six distinct nonce files.
        original_state = (self.runner.state / 'default.json').read_bytes()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            baseline = main(self.root, self.runner, disk=self.root / 'disk',
                            state=self.runner.state, certs=self.root / 'certs')
            (self.root / 'setup-key').unlink()
            self.runner.waits.add('continue-upgrade')
            client_upgrade = main(self.root, self.runner, disk=self.root / 'disk',
                                  state=self.runner.state, certs=self.root / 'certs')
            client_reboot = main(self.root, self.runner, disk=self.root / 'disk',
                                 state=self.runner.state, certs=self.root / 'certs')
            self.runner.waits.add('continue-server-upgrade')
            server = main(self.root, self.runner, disk=self.root / 'disk',
                          state=self.runner.state, certs=self.root / 'certs')
        self.assertEqual((baseline, client_upgrade, client_reboot, server), (1, 0, 1, 0))
        lines = output.getvalue().splitlines()
        markers = ['E2E-BASELINE-VERSION: 0.82.0', 'E2E-BASELINE-IP: 100.64.0.1',
                   'UPGRADE-BASELINE-P2P-PASS', 'UPGRADE-BASELINE-READY',
                   'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS', 'UPGRADE-STATE-PASS',
                   'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS', 'UPGRADE-REBOOT-PASS',
                   'E2E-CLIENT-VERSION: 0.84.0', 'UPGRADE-RELAY-PASS',
                   'UPGRADE-CLIENT-PHASE-READY', 'UPGRADE-SERVER-P2P-PASS',
                   'UPGRADE-SERVER-RELAY-PASS', 'E2E-GUEST-VERSION: 0.84.0',
                   'VERSION-UPGRADE-PASS', 'RELAY-OVERLAY-PASS']
        self.assertEqual([line for line in lines if line in markers], markers)
        self.assertEqual(lines.count('Connection type: P2P'), 3)
        self.assertEqual(lines.count('Connection type: Relayed'), 2)
        self.assertEqual(lines.count('FAIL: payload-invalid'), 2)  # Host release waits.
        self.assertEqual((self.runner.state / 'default.json').read_bytes(), original_state)
        self.assertEqual([event for event in self.runner.events if event.startswith('fetch:/')],
                         ['fetch:/p2p-nonce', 'fetch:/upgrade-p2p-nonce',
                          'fetch:/upgrade-relay-nonce', 'fetch:/server-p2p-nonce',
                          'fetch:/server-relay-nonce'])
        self.assertEqual(self.config.mode, 'version')
        self.assertEqual(self.config.candidate_release, '1')
        self.assertEqual(self.runner.installed(), 'P:netbird\nV:0.84.0-r1\n')
        self.assertEqual((self.root / 'disk' / 'ip').read_text(), '100.64.0.1\n')
        self.assertTrue((self.root / 'disk' / 'state.snapshot').is_file())
        self.assertEqual(self.runner.ip, '100.64.0.1')
        self.assertEqual(self.runner.events.count('netbird up --setup-key'), 1)
        self.assertEqual(self.runner.events.count('netbird up --management-url'), 3)
        self.assertNotIn('secret-token', output.getvalue())
        self.assertNotIn('PrivateKey', output.getvalue())
        self.assertNotIn('aGVsbG8=', output.getvalue())

    def test_baseline_requires_identity_and_host_checkpoint_before_upgrade(self):
        (self.root / 'version-upgrade').touch()
        lines = self.markers(lambda: run_version_upgrade_guest(self.config, self.runner))
        self.assertEqual(lines[-2:], ['UPGRADE-BASELINE-P2P-PASS', 'UPGRADE-BASELINE-READY'])
        self.assertLess(lines.index('E2E-BASELINE-VERSION: 0.82.0'),
                        lines.index('E2E-BASELINE-IP: 100.64.0.1'))
        self.assertLess(lines.index('E2E-BASELINE-IP: 100.64.0.1'),
                        lines.index('UPGRADE-BASELINE-P2P-PASS'))
        self.assertLess(self.runner.events.index('fetch:/p2p-nonce'), self.runner.events.index('wait:continue-upgrade'))
        self.assertNotIn('apk add', ' '.join(self.runner.events))
        self.assertTrue((self.config.disk / 'state.snapshot').exists())
    def test_baseline_rejects_non_overlay_root_ip_before_marker_or_checkpoint(self):
        self.runner.ip = '192.0.2.9'
        output = io.StringIO()
        with contextlib.redirect_stdout(output), self.assertRaises(GuestFailure) as caught:
            run_version_upgrade_guest(self.config, self.runner)
        self.assertEqual(caught.exception.code, 'state-invalid')
        self.assertNotIn('E2E-BASELINE-IP:', output.getvalue())
        self.assertNotIn('UPGRADE-BASELINE-READY', output.getvalue())
    def test_reboot_resumes_verified_snapshot_and_final_version_measured_after_relay(self):
        (self.root / 'version-upgrade').touch()
        (self.root / 'upgrade-netbird.apk').write_bytes(b'apk')
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        intermediate = self.markers(lambda: run_version_upgrade_guest(self.config, self.runner))
        self.assertIn('UPGRADE-P2P-PASS', intermediate)
        self.assertEqual(self.runner.events[-1], 'reboot')
        self.assertNotIn('UPGRADE-CLIENT-PHASE-READY', intermediate)
        resumed = self.markers(lambda: run_version_upgrade_guest(self.config, self.runner))
        self.assertEqual(resumed[-1], 'UPGRADE-CLIENT-PHASE-READY')
        self.assertLess(self.runner.events.index('fetch:/upgrade-relay-nonce'), self.runner.events.index('wait:continue-server-upgrade'))
        self.runner.waits.add('continue-server-upgrade')
        final = self.markers(lambda: run_version_upgrade_guest(self.config, self.runner))
        self.assertEqual(final[-3:], ['E2E-GUEST-VERSION: 0.84.0', 'VERSION-UPGRADE-PASS', 'RELAY-OVERLAY-PASS'])
        self.assertLess(self.runner.events.index('fetch:/server-p2p-nonce'), self.runner.events.index('fetch:/server-relay-nonce'))
        self.assertEqual(len(set(p for p in self.runner.events if p.startswith('fetch:/'))), 5)
    def _assert_server_stage_before_failed_proof(self, failing_path, stage):
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        run_version_upgrade_guest(self.config, self.runner)
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.waits.add('continue-server-upgrade')
        original_fetch = self.runner.fetch
        def failing_fetch(path):
            result = original_fetch(path)
            return '' if path == failing_path else result
        with patch.object(self.runner, 'fetch', side_effect=failing_fetch):
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(GuestFailure) as caught:
                run_version_upgrade_guest(self.config, self.runner)
            self.assertEqual(caught.exception.code, 'payload-invalid')
            lines = output.getvalue().splitlines()
            self.assertEqual(lines.count(stage), 1)
            self.assertNotIn('UPGRADE-SERVER-RELAY-PASS', lines)
            if failing_path == '/server-p2p-nonce':
                self.assertNotIn('UPGRADE-SERVER-P2P-PASS', lines)
                self.assertNotIn('UPGRADE-STAGE: server-relay-proof', lines)
            else:
                self.assertLess(lines.index('UPGRADE-SERVER-P2P-PASS'), lines.index(stage))
                self.assertNotIn('VERSION-UPGRADE-PASS', lines)

    def test_server_p2p_stage_before_failed_proof(self):
        self._assert_server_stage_before_failed_proof('/server-p2p-nonce',
                                                      'UPGRADE-STAGE: server-p2p-proof')

    def test_server_relay_stage_before_failed_proof(self):
        self._assert_server_stage_before_failed_proof('/server-relay-nonce',
                                                      'UPGRADE-STAGE: server-relay-proof')

    def test_new_process_server_checkpoint_rejects_before_network_or_relay_mutation(self):
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        run_version_upgrade_guest(self.config, self.runner)
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.assertEqual((self.config.disk / 'phase').read_text().split()[0], 'server')
        fresh = Runner(self.root)
        fresh.db = 'P:netbird\nV:0.84.0-r1\n'
        fresh.version = '0.84.0'
        fresh.waits.add('continue-server-upgrade')
        with self.assertRaises(GuestFailure) as caught:
            run_version_upgrade_guest(self.config, fresh)
        self.assertEqual(caught.exception.code, 'state-invalid')
        self.assertEqual(fresh.events, [])

    def test_resume_rejects_changed_private_state(self):
        (self.root / 'version-upgrade').touch()
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        (self.runner.state / 'default.json').write_text(json.dumps({'PrivateKey':'bGVha2Vk', 'ManagementURL':{'Scheme':'https','Host':'example.org'}}))
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
    def test_missing_setup_key_and_changed_release_are_fail_closed(self):
        (self.root / 'setup-key').unlink()
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        (self.root / 'setup-key').write_text('secret-token')
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        (self.root / 'candidate-release').write_text('3')
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(GuestConfig.from_share(self.root, disk=self.config.disk, state=self.runner.state), self.runner)
    def test_candidate_apk_change_after_baseline_is_rejected(self):
        (self.root / 'upgrade-netbird.apk').write_bytes(b'apk')
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        (self.root / 'upgrade-netbird.apk').write_bytes(b'changed')
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.assertNotIn('apk add', ' '.join(self.runner.events))

    def test_resume_rejects_changed_overlay_ip_and_candidate_version(self):
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.ip = '100.64.0.9'
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.assertNotIn('reboot', self.runner.events)

    def test_stale_candidate_daemon_never_reaches_reboot(self):
        class Stale(Runner):
            def status_json(self):
                measured = json.loads(super().status_json())
                measured['daemonVersion'] = '0.82.0'
                return json.dumps(measured).encode()
        stale = Stale(self.root)
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, stale)
        stale.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, stale)
        self.assertNotIn('reboot', stale.events)

    def test_duplicate_nonces_are_rejected_before_runner_io(self):
        (self.root / 'server-relay-nonce').write_text('one')
        with self.assertRaises(GuestFailure): GuestConfig.from_share(self.root, disk=self.config.disk, state=self.runner.state)
        self.assertEqual(self.runner.events, [])

    def test_fresh_share_routes_through_cli_with_measured_p2p_and_relay(self):
        (self.root / 'version-upgrade').unlink()
        (self.root / 'upgrade-netbird.apk').unlink()
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            (self.root / name).unlink()
        self.runner.version = '0.84.0'
        self.runner.db = 'P:netbird\nV:0.84.0-r2\n'
        config = GuestConfig.from_share(self.root)
        self.assertEqual(config.mode, 'fresh')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(self.root, self.runner, disk=self.root / 'disk',
                        state=self.runner.state, certs=self.root / 'certs')
        self.assertEqual(code, 0)
        lines = output.getvalue().splitlines()
        self.assertEqual(lines[-2:], ['E2E-GUEST-VERSION: 0.84.0', 'RELAY-OVERLAY-PASS'])
        self.assertIn('P2P-OVERLAY-PASS', lines)
        self.assertNotIn('RELAY-STOP-DONE', lines)
        self.assertNotIn('RELAY-SERVICE-LAUNCHED', lines)
        self.assertIn('RELAY-STOP-BEGIN', lines)
        self.assertLess(self.runner.events.index('force-relay'), self.runner.events.index('fetch:/relay-nonce'))
        self.assertLess(self.runner.events.index('fetch:/p2p-nonce'), self.runner.events.index('fetch:/relay-nonce'))
        self.assertNotIn('apk add', ' '.join(self.runner.events))

    def test_fresh_cli_emits_only_fixed_json_failure_and_no_secret(self):
        (self.root / 'version-upgrade').unlink()
        (self.root / 'upgrade-netbird.apk').unlink()
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            (self.root / name).unlink()
        class InvalidJSON(Runner):
            def status_json(self):
                measured = json.loads(super().status_json())
                if self.events.count('status-json') > 1:
                    measured['peers']['details'][0]['connectionType'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
                return json.dumps(measured).encode()
        runner = InvalidJSON(self.root)
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            code = main(self.root, runner, disk=self.root / 'disk',
                        state=runner.state, certs=self.root / 'certs')
        self.assertNotEqual(code, 0)
        self.assertEqual(output.getvalue().splitlines()[-2:], [
            'E2E-TRANSPORT-DIAG: pre-parser-rejected',
            'FAIL: status-transport-invalid',
        ])
        self.assertNotIn('SYNTHETIC_SECRET_DO_NOT_LOG', output.getvalue())
        self.assertNotIn('fetch:/p2p-nonce', runner.events)
    def test_fresh_checkpoint_cannot_substitute_for_nonce_boundary_version(self):
        (self.root / 'version-upgrade').unlink()
        (self.root / 'upgrade-netbird.apk').unlink()
        class Flip(Runner):
            def status_json(self):
                document = json.loads(super().status_json())
                if self.events.count('status-json') > 1:
                    document['daemonVersion'] = '0.84.0'
                return json.dumps(document).encode()
        runner = Flip(self.root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = main(self.root, runner, disk=self.root / 'disk',
                        state=runner.state, certs=self.root / 'certs')
        self.assertEqual(code, 1)
        self.assertIn('FAIL: status-transport-invalid', output.getvalue())
        self.assertNotIn('P2P-OVERLAY-PASS', output.getvalue())
        self.assertNotIn('fetch:/p2p-nonce', runner.events)

    def test_conffile_share_routes_through_cli_preserving_sentinels(self):
        (self.root / 'version-upgrade').unlink()
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            (self.root / name).unlink()
        self.runner.upgrade_version = '0.82.0'
        self.runner.upgrade_release = '2'  # Legacy conffile-mode revision bump.
        config = GuestConfig.from_share(self.root, certs=self.root / 'certs')
        self.assertEqual(config.mode, 'conffile')
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(self.root, self.runner, disk=self.root / 'disk',
                        state=self.runner.state, certs=self.root / 'certs')
        self.assertEqual(code, 0)
        lines = output.getvalue().splitlines()
        self.assertIn('CONFFILE-UPGRADE-PASS', lines)
        self.assertIn('P2P-OVERLAY-PASS', lines)
        self.assertNotIn('RELAY-STOP-DONE', lines)
        self.assertNotIn('RELAY-SERVICE-LAUNCHED', lines)
        self.assertIn('RELAY-STOP-BEGIN', lines)
        self.assertLess(self.runner.events.index('force-relay'), self.runner.events.index('fetch:/relay-nonce'))
        self.assertEqual(lines[-2:], ['E2E-GUEST-VERSION: 0.82.0', 'RELAY-OVERLAY-PASS'])
        self.assertLess(self.runner.events.index('fetch:/p2p-nonce'), self.runner.events.index('fetch:/relay-nonce'))
        self.assertIn('apk add', ' '.join(self.runner.events))
        self.assertEqual((self.root / 'certs' / 'device.pem').read_text(), 'certificate-sentinel\n')
        self.assertEqual((self.root / 'certs' / 'device.key').read_text(), 'key-sentinel\n')
        self.assertEqual((self.root / 'certs' / 'device.key').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / 'certs').stat().st_mode & 0o777, 0o700)
    def test_cli_sanitizes_secret_bearing_exception(self):
        class Bad(Runner):
            def configure_network(self): raise RuntimeError('secret-token')
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            code = main(self.root, Bad(self.root))
        self.assertNotEqual(code, 0)
        self.assertTrue(output.getvalue().startswith('FAIL: '))
        self.assertNotIn('secret-token', output.getvalue())

class StatusJsonAcquisitionTests(unittest.TestCase):
    def run_child(self, script, *, active=False):
        real = subprocess.Popen
        seen = []
        def spawn(argv, **kwargs):
            self.assertEqual(argv, ('netbird', 'status', '--json'))
            self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stdout'], subprocess.PIPE)
            child = real((sys.executable, '-c', script), stdout=kwargs['stdout'],
                         stderr=kwargs['stderr'])
            seen.append(child)
            return child
        captured_out, captured_err = io.StringIO(), io.StringIO()
        with patch('guest_e2e.subprocess.Popen', side_effect=spawn), \
                contextlib.redirect_stdout(captured_out), contextlib.redirect_stderr(captured_err):
            try: result = SystemRunner(None).status() if active else SystemRunner(None).status_json()
            except GuestFailure as exc:
                self.assertEqual(str(exc), 'status-transport-invalid')
                self.assertIsNone(exc.__context__)
                result = None
        self.assertNotIn('SYNTHETIC_SECRET', captured_out.getvalue() + captured_err.getvalue())
        self.assertEqual(len(seen), 1)
        self.assertIsNotNone(seen[0].returncode, 'child must be reaped')
        return result

    def test_exact_limit_is_returned_without_decoding_or_stderr(self):
        result = self.run_child("import os; os.write(2,b'SYNTHETIC_SECRET'); os.write(1,b'\\xff'*(256*1024))")
        self.assertEqual(result, b'\xff' * (256 * 1024))
    def test_active_status_uses_only_json_process_and_never_emits_child_secret(self):
        result = self.run_child("import os; os.write(2,b'SYNTHETIC_SECRET'); os.write(1,b'{}')", active=True)
        self.assertEqual(result, b'{}')

    def test_one_byte_over_limit_fails_and_reaps(self):
        self.assertIsNone(self.run_child("import os; os.write(1,b'SYNTHETIC_SECRET'+b'x'*(256*1024)); import time; time.sleep(20)"))

    def test_timeout_and_empty_and_nonzero_fail_without_leak(self):
        for script in ("import os,time; os.write(1,b'SYNTHETIC_SECRET'); time.sleep(20)",
                       "pass", "import os; os.write(1,b'SYNTHETIC_SECRET'); os.write(2,b'SYNTHETIC_SECRET'); raise SystemExit(4)"):
            with self.subTest(script=script):
                self.assertIsNone(self.run_child(script))

class StatusProjectionTests(unittest.TestCase):
    def test_all_version_checkpoints_reject_daemon_states_without_retry_or_private_output(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        for value, subtype in (('Idle', 'daemon-state-idle'),
                               ('NeedsLogin', 'daemon-state-needs-login'),
                               ('LoginFailed', 'daemon-state-login-failed'),
                               ('SessionExpired', 'daemon-state-session-expired'),
                               (secret, 'daemon-state-unknown'),
                               ('idle', 'daemon-state-unknown'),
                               (False, 'daemon-state-shape')):
            for checkpoint in (_versions, _final_version):
                with self.subTest(value=value, checkpoint=checkpoint.__name__), tempfile.TemporaryDirectory() as directory:
                    runner = Runner(Path(directory))
                    frame = json.loads(runner.status_json()); runner.events.clear()
                    frame['daemonStatus'] = value
                    frame['private'] = secret
                    output = io.StringIO()
                    with patch.object(runner, 'status_json', return_value=json.dumps(frame).encode()) as read, \
                            contextlib.redirect_stdout(output), self.assertRaises(GuestFailure) as caught:
                        checkpoint(runner, '0.82.0')
                    read.assert_called_once_with()
                    self.assertEqual(runner.events, [])
                    self.assertEqual(caught.exception.code, 'status-versions-invalid')
                    self.assertIsNone(caught.exception.__context__)
                    self.assertEqual(output.getvalue(),
                                     f'E2E-CONTROL-SUBCATEGORY: {subtype}\n'
                                     'E2E-JSON-CATEGORY: control-field-or-state\n'
                                     'E2E-VERSION-DIAG: schema-rejected\n')
                    self.assertNotIn(secret, output.getvalue())

    def test_final_checkpoint_remains_strict_on_false_link_without_values(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            raw = json.loads(runner.status_json())
            raw['management']['connected'] = False
            raw['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            for checkpoint in (_final_version,):
                output = io.StringIO()
                with patch.object(runner, 'status_json', return_value=json.dumps(raw).encode()) as read, contextlib.redirect_stdout(output):
                    with self.assertRaises(GuestFailure) as caught:
                        checkpoint(runner, '0.82.0')
                read.assert_called_once_with()
                self.assertIsNone(caught.exception.__context__)
                self.assertEqual(output.getvalue(),
                                 'E2E-CONTROL-SUBCATEGORY: link-not-connected\n'
                                 'E2E-JSON-CATEGORY: control-field-or-state\n'
                                 'E2E-VERSION-DIAG: schema-rejected\n')

    def test_final_version_and_ip_reject_connecting_with_full_empty_ip_witness(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            frame = json.loads(runner.status_json()); runner.events.clear()
            frame.update(daemonStatus='Connecting', netbirdIp='',
                         sshServer={'enabled': False, 'sessions': []},
                         private='SYNTHETIC_SECRET_DO_NOT_LOG')
            raw = json.dumps(frame).encode()
            with patch.object(runner, 'status_json', return_value=raw) as read:
                output = io.StringIO()
                with contextlib.redirect_stdout(output), self.assertRaises(GuestFailure) as caught:
                    _final_version(runner, '0.82.0')
                self.assertEqual(caught.exception.code, 'status-versions-invalid')
                self.assertEqual(output.getvalue(),
                    'E2E-CONTROL-SUBCATEGORY: daemon-state-connecting\n'
                    'E2E-JSON-CATEGORY: control-field-or-state\n'
                    'E2E-VERSION-DIAG: schema-rejected\n')
                with self.assertRaises(GuestFailure) as caught:
                    _ip(None, runner)
                self.assertEqual(caught.exception.code, 'state-invalid')
            self.assertEqual(read.call_count, 2)
            self.assertEqual(runner.events, [])

    def test_initial_checkpoint_retries_fully_valid_false_links_then_connects(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            good = json.loads(runner.status_json()); runner.events.clear()
            waiting = json.loads(json.dumps(good))
            waiting['management']['connected'] = False
            waiting['signal']['connected'] = False
            waiting['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            frames = iter([json.dumps(waiting).encode(), json.dumps(good).encode()])
            output = io.StringIO()
            with patch.object(runner, 'status_json', side_effect=lambda: (runner.events.append('status-json'), next(frames))[1]), patch.object(runner, 'sleep', side_effect=lambda _: runner.events.append(('sleep', 1))), contextlib.redirect_stdout(output):
                self.assertEqual(_versions(runner, '0.82.0'), '0.82.0')
            self.assertEqual(runner.events, ['status-json', ('sleep', 1), 'status-json'])
            self.assertEqual(output.getvalue(), '')

    def test_initial_connecting_empty_or_cidr_ip_then_connected(self):
        for ip in ('', '100.64.0.1/16'):
            with self.subTest(ip=ip), tempfile.TemporaryDirectory() as directory:
                runner = Runner(Path(directory))
                good = json.loads(runner.status_json()); runner.events.clear()
                waiting = json.loads(json.dumps(good))
                waiting['daemonStatus'] = 'Connecting'
                waiting['netbirdIp'] = ip
                waiting['management']['connected'] = False
                waiting['signal']['connected'] = False
                waiting['sshServer'] = {'enabled': False, 'sessions': []}
                waiting['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
                frames = iter((json.dumps(waiting).encode(), json.dumps(good).encode()))
                output = io.StringIO()
                with patch.object(runner, 'status_json', side_effect=lambda: (runner.events.append('status-json'), next(frames))[1]), patch.object(runner, 'sleep', side_effect=lambda _: runner.events.append(('sleep', 1))), contextlib.redirect_stdout(output):
                    self.assertEqual(_versions(runner, '0.82.0'), '0.82.0')
                self.assertEqual(runner.events, ['status-json', ('sleep', 1), 'status-json'])
                self.assertEqual(output.getvalue(), '')

    def test_connecting_exhausts_twenty_with_priority_over_links_and_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            frame = json.loads(runner.status_json()); runner.events.clear()
            frame.update(daemonStatus='Connecting', netbirdIp='', cliVersion='0.84.0',
                         sshServer={'enabled': False, 'sessions': []},
                         private='SYNTHETIC_SECRET_DO_NOT_LOG')
            frame['signal']['connected'] = False
            output = io.StringIO()
            with patch.object(runner, 'status_json', return_value=json.dumps(frame).encode()) as read, patch.object(runner, 'sleep', side_effect=lambda seconds: runner.events.append(('sleep', seconds))), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            self.assertEqual(read.call_count, 20)
            self.assertEqual(runner.events, [('sleep', 1)] * 19)
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: daemon-connecting\n')

    def test_connecting_bad_unrelated_peer_immediate_on_first_or_second_read(self):
        for bad_on in (1, 2):
            with self.subTest(bad_on=bad_on), tempfile.TemporaryDirectory() as directory:
                runner = Runner(Path(directory))
                valid = json.loads(runner.status_json()); runner.events.clear()
                valid['daemonStatus'] = 'Connecting'; valid['netbirdIp'] = ''
                valid['sshServer'] = {'enabled': False, 'sessions': []}
                bad = json.loads(json.dumps(valid))
                bad['peers']['details'].append(dict(bad['peers']['details'][0],
                    netbirdIp='100.64.0.3', publicKey='other-key', fqdn='other.example',
                    connectionType='invalid'))
                bad['peers']['total'] = 2; bad['peers']['connected'] = 2
                bad['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
                frames = iter((bad,) if bad_on == 1 else (valid, bad))
                output = io.StringIO()
                with patch.object(runner, 'status_json', side_effect=lambda: (runner.events.append('status-json'), json.dumps(next(frames)).encode())[1]) as read, patch.object(runner, 'sleep', side_effect=lambda _: runner.events.append(('sleep', 1))), contextlib.redirect_stdout(output):
                    with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
                self.assertEqual(read.call_count, bad_on)
                self.assertEqual(runner.events, ['status-json', ('sleep', 1)] * (bad_on - 1) + ['status-json'])
                self.assertEqual(caught.exception.code, 'status-versions-invalid')
                self.assertEqual(output.getvalue(), 'E2E-JSON-CATEGORY: peer-field-or-state\nE2E-VERSION-DIAG: schema-rejected\n')

    def test_false_link_exhausts_exactly_twenty_and_takes_priority_over_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            frame = json.loads(runner.status_json()); runner.events.clear()
            frame['signal']['connected'] = False
            frame['cliVersion'] = '0.84.0'
            frame['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            output = io.StringIO()
            with patch.object(runner, 'status_json', return_value=json.dumps(frame).encode()) as read, patch.object(runner, 'sleep', side_effect=lambda _: runner.events.append(('sleep', 1))), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(runner.events.count(('sleep', 1)), 19)
            self.assertEqual(read.call_count, 20)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: link-not-connected\n')

    def test_persistent_matching_versions_with_false_management_never_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            frame = json.loads(runner.status_json()); runner.events.clear()
            frame['management']['connected'] = False
            frame['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            output = io.StringIO()
            with patch.object(runner, 'status_json', return_value=json.dumps(frame).encode()) as read, contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            self.assertEqual(read.call_count, 20)
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: link-not-connected\n')
            self.assertNotIn('SYNTHETIC_SECRET', output.getvalue() + repr(caught.exception))
            self.assertEqual(runner.events, [])

    def test_false_link_with_malformed_unrelated_peer_fails_immediately(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            frame = json.loads(runner.status_json()); runner.events.clear()
            frame['management']['connected'] = False
            other = dict(frame['peers']['details'][0], netbirdIp='100.64.0.3',
                         publicKey='other-key', fqdn='other.example', connectionType='invalid')
            frame['peers']['details'].append(other)
            frame['peers']['total'] = 2
            frame['peers']['connected'] = 2
            frame['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            output = io.StringIO()
            with patch.object(runner, 'status_json', return_value=json.dumps(frame).encode()) as read, contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            read.assert_called_once_with()
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(runner.events, [])
            self.assertEqual(output.getvalue(), 'E2E-JSON-CATEGORY: peer-field-or-state\nE2E-VERSION-DIAG: schema-rejected\n')

    def test_second_disconnected_observation_with_bad_other_peer_stops_before_third_read(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            valid = json.loads(runner.status_json()); runner.events.clear()
            valid['management']['connected'] = False
            bad = json.loads(json.dumps(valid))
            bad['management']['connected'] = True
            bad['signal']['connected'] = False
            bad['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            bad['peers']['details'].append(dict(bad['peers']['details'][0],
                netbirdIp='100.64.0.3', publicKey='other-key', fqdn='other.example',
                connectionType='invalid'))
            bad['peers']['total'] = 2
            bad['peers']['connected'] = 2
            frames = iter((json.dumps(valid).encode(), json.dumps(bad).encode()))
            output = io.StringIO()
            with patch.object(runner, 'status_json', side_effect=lambda: (runner.events.append('status-json'), next(frames))[1]) as read, patch.object(runner, 'sleep', side_effect=lambda _: runner.events.append(('sleep', 1))), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(read.call_count, 2)
            self.assertEqual(runner.events, ['status-json', ('sleep', 1), 'status-json'])
            self.assertEqual(output.getvalue(), 'E2E-JSON-CATEGORY: peer-field-or-state\nE2E-VERSION-DIAG: schema-rejected\n')

    def test_final_version_read_failure_is_single_observation_and_private(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            reads = []
            def fail_read():
                reads.append('status-json')
                raise RuntimeError(secret)
            output = io.StringIO()
            with patch.object(runner, 'status_json', side_effect=fail_read), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _final_version(runner, '0.82.0')
            self.assertEqual(reads, ['status-json'])
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: read-failed\n')
            self.assertNotIn(secret, output.getvalue())
            self.assertNotIn('E2E-GUEST-VERSION:', output.getvalue())

    def test_final_version_schema_failure_is_single_observation_and_private(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            output = io.StringIO()
            with patch('guest_e2e.decode_status_json', side_effect=ValueError(secret)), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _final_version(runner, '0.82.0')
            self.assertEqual(runner.events, ['status-json'])
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: schema-rejected\n')
            self.assertNotIn(secret, output.getvalue())
            self.assertNotIn('E2E-GUEST-VERSION:', output.getvalue())

    def test_final_version_cli_or_daemon_mismatch_emits_one_closed_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            for field in ('cliVersion', 'daemonVersion'):
                runner.events.clear()
                raw = json.loads(runner.status_json())
                runner.events.clear()
                raw[field] = '0.84.0'
                raw['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
                output = io.StringIO()
                with patch.object(runner, 'status_json', return_value=json.dumps(raw).encode()) as read, contextlib.redirect_stdout(output):
                    with self.assertRaises(GuestFailure) as caught:
                        _final_version(runner, '0.82.0')
                read.assert_called_once_with()
                self.assertEqual(caught.exception.code, 'status-versions-invalid')
                self.assertIsNone(caught.exception.__context__)
                self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: version-mismatch\n')
                self.assertNotIn('E2E-GUEST-VERSION:', output.getvalue())

    def test_final_version_valid_observation_has_no_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(_final_version(runner, '0.82.0'), '0.82.0')
            self.assertEqual(runner.events, ['status-json'])
            self.assertEqual(output.getvalue(), '')

    def test_version_checkpoint_classifies_private_read_and_decode_failures(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            output = io.StringIO()
            def read_failure():
                raise RuntimeError(secret)
            with patch.object(runner, 'status_json', side_effect=read_failure), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: read-failed\n')
            self.assertEqual(runner.events, [])
            output = io.StringIO()
            with patch('guest_e2e.decode_readiness_json', side_effect=ValueError(secret)), contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertIsNone(caught.exception.__context__)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: schema-rejected\n')
            self.assertEqual(runner.events, ['status-json'])

    def test_version_mismatch_only_after_twenty_decoded_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            runner.version = '0.84.0'
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                with self.assertRaises(GuestFailure) as caught:
                    _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertEqual(runner.events.count('status-json'), 20)
            self.assertEqual(output.getvalue(), 'E2E-VERSION-DIAG: version-mismatch\n')

    def test_versions_and_root_ip_read_json_not_text(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Runner(Path(directory))
            config = type('Config', (), {})()
            self.assertEqual(_versions(runner, '0.82.0'), '0.82.0')
            self.assertEqual(_ip(config, runner, '100.64.0.1'), '100.64.0.1')
            self.assertNotIn('status', runner.events)
            runner.ip = '100.64.0.9'
            with self.assertRaises(GuestFailure) as caught: _ip(config, runner, '100.64.0.1')
            self.assertEqual(caught.exception.code, 'state-invalid')

    def test_mismatched_cli_version_cannot_pass_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            class Mismatch(Runner):
                def status_json(self):
                    data = json.loads(super().status_json())
                    data['cliVersion'] = '0.84.0'
                    return json.dumps(data).encode()
            runner = Mismatch(Path(directory))
            with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')

    def test_invalid_json_does_not_retry_ambiguous_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            class Malformed(Runner):
                def status_json(self):
                    self.events.append('status-json')
                    return b'{"private":"SYNTHETIC_SECRET",'
                def sleep(self, seconds): self.events.append('retry')
            runner = Malformed(Path(directory))
            with self.assertRaises(GuestFailure) as caught: _versions(runner, '0.82.0')
            self.assertEqual(caught.exception.code, 'status-versions-invalid')
            self.assertEqual(runner.events, ['status-json'])

    def test_final_version_marker_uses_json_not_legacy_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in {'management-url': 'https://example.org', 'peer-ip': '100.64.0.2',
                    'payload-port': '8080', 'setup-key': 'secret-token', 'p2p-nonce': 'one',
                    'relay-nonce': 'two'}.items():
                (root / name).write_text(value)
            class Distinct(Runner):
                def status(self):
                    return self.status_json()
            runner = Distinct(root)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main(root, runner, state=runner.state, disk=root / 'disk', certs=root / 'certs')
            self.assertEqual(code, 0)
            self.assertIn('E2E-GUEST-VERSION: 0.82.0', output.getvalue())
            self.assertEqual(runner.events[-1], 'status-json')
            self.assertNotIn('legacy-status', runner.events)

if __name__ == '__main__': unittest.main()
