"""Scenario tests against bounded external runner and real private checkpoints."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from guest_checks import GuestFailure
from guest_e2e import GuestConfig, run_version_upgrade_guest, main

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
        self.available = 100000
        self.waits = set()
        self.relay = None
        self.payload = {'/p2p-nonce':'one', '/relay-nonce':'two', '/upgrade-p2p-nonce':'three',
                        '/upgrade-relay-nonce':'four', '/server-p2p-nonce':'five', '/server-relay-nonce':'six'}
    def status(self):
        self.events.append('status')
        return STATUS.format(kind=self.kind, version=self.version).replace('100.64.0.1', self.ip)
    def fetch(self, path):
        self.events.append('fetch:' + path)
        return self.payload.get(path, '')
    def sleep(self, seconds):
        pass
    def command(self, *argv, input=None, env=None):
        self.events.append(' '.join(argv[:3]))
        if argv[:2] == ('apk', 'add'):
            self.db = f'P:netbird\nV:{self.upgrade_version}-r2\n'
        if argv[:3] == ('/etc/init.d/netbird', 'restart') or argv[:2] == ('netbird', 'up') and self.db.endswith('0.84.0-r2\n'):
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
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name, value in {'management-url':'https://example.org','peer-ip':'100.64.0.2',
                            'payload-port':'8080','setup-key':'secret-token','baseline-version':'0.82.0',
                            'baseline-release':'1','candidate-version':'0.84.0','candidate-release':'2',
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
    def test_new_process_server_checkpoint_rejects_before_network_or_relay_mutation(self):
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.runner.waits.add('continue-upgrade')
        (self.root / 'setup-key').unlink()
        run_version_upgrade_guest(self.config, self.runner)
        with self.assertRaises(GuestFailure): run_version_upgrade_guest(self.config, self.runner)
        self.assertEqual((self.config.disk / 'phase').read_text().split()[0], 'server')
        fresh = Runner(self.root)
        fresh.db = 'P:netbird\nV:0.84.0-r2\n'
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
            def status(self):
                measured = super().status()
                return measured.replace('0.84.0', '0.82.0')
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

    def test_fresh_cli_emits_only_fixed_ssh_shape_and_terminal_failure(self):
        (self.root / 'version-upgrade').unlink()
        (self.root / 'upgrade-netbird.apk').unlink()
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            (self.root / name).unlink()
        class InvalidSSH(Runner):
            def status(self):
                return (super().status() + 'SSH Server: Enabled\n'
                        '  [[2001:db8::1]:22] SYNTHETIC_SECRET_DO_NOT_LOG\n')
        runner = InvalidSSH(self.root)
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            code = main(self.root, runner, disk=self.root / 'disk',
                        state=runner.state, certs=self.root / 'certs')
        self.assertNotEqual(code, 0)
        self.assertEqual(output.getvalue().splitlines()[-5:], [
            'E2E-TRANSPORT-DIAG: pre-parser-rejected',
            'E2E-PARSER-CATEGORY: pre-outside-section',
            'E2E-OUTSIDE-SECTION: pre-ssh',
            'E2E-SSH-REJECTION: pre-ssh-entry-shape',
            'FAIL: status-transport-invalid',
        ])
        self.assertNotIn('SYNTHETIC_SECRET_DO_NOT_LOG', output.getvalue())
        self.assertNotIn('fetch:/p2p-nonce', runner.events)

    def test_conffile_share_routes_through_cli_preserving_sentinels(self):
        (self.root / 'version-upgrade').unlink()
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            (self.root / name).unlink()
        self.runner.upgrade_version = '0.82.0'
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

if __name__ == '__main__': unittest.main()
