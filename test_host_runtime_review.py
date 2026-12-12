"""Independent-review regressions: ownership, provenance, and secret argv."""
import gzip
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from host_runtime import Fixture, GuestVM, HostGateError, ResourceCleanupError, RunConfig
from test_host_runtime import ExitingPidfdPoll, FakeCLI, SECRET

ROOT = Path(__file__).resolve().parent


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.image = self.root / 'guest.img.gz'
        self.image.write_bytes(gzip.compress(b'disk'))
        self.env = {'NETBIRD_TEST_VERSION': '0.84.0', 'RUNNER_TEMP': str(self.root), 'GITHUB_RUN_ID': '123'}
        for name, result in [('host_runtime.platform.machine', 'x86_64'), ('host_runtime.os.geteuid', 0)]:
            patcher = patch(name, return_value=result)
            patcher.start()
            self.addCleanup(patcher.stop)
        import host_runtime
        self.real_identity = host_runtime._qemu_identity
        patcher = patch('host_runtime._qemu_identity', return_value=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        for target, kwargs in (
            ('host_runtime.os.pidfd_open', {'return_value': 71}),
            ('host_runtime.signal.pidfd_send_signal', {'return_value': None}),
            ('host_runtime._pidfd_poll', {'side_effect': ExitingPidfdPoll}),
            ('host_runtime._close_pidfd', {'return_value': None}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)
        def stop(pid, signal):
            if signal == 0:
                raise ProcessLookupError()
        patcher = patch('host_runtime.os.kill', side_effect=stop)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.config = RunConfig.from_env('x86_64', self.image, self.env)

    def vm(self):
        return GuestVM(self.config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2')

    def test_pid_reuse_after_identity_cannot_signal_unrelated_numeric_pid(self):
        fake = FakeCLI()
        operations = []
        class Poll:
            def register(self, fd, events):
                operations.append(('register', fd))
            def poll(self, timeout):
                return [] if timeout == 0 else [(71, 1)]
        def identity(pid, config):
            operations.append(('identity', pid))
            return True
        def send(fd, sig, _info):
            operations.append(('pidfd_signal', fd, sig))
            # Original exited and its numeric PID now belongs to a stranger.
            raise ProcessLookupError()
        numeric = []
        def numeric_kill(pid, sig):
            numeric.append((pid, sig))
            if sig == 0:
                raise ProcessLookupError()
        with patch('host_runtime.run_checked', fake), \
             patch('host_runtime._qemu_identity', side_effect=identity), \
             patch('host_runtime.os.pidfd_open', return_value=71, create=True), \
             patch('signal.pidfd_send_signal', side_effect=send), \
             patch('host_runtime._pidfd_poll', return_value=Poll()), \
             patch('host_runtime._close_pidfd'), \
             patch('host_runtime.os.kill', side_effect=numeric_kill):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertIn(('identity', 424242), operations)
        self.assertIn(('pidfd_signal', 71, 15), operations)
        self.assertEqual(numeric, [])
        self.assertTrue((self.config.state / 'disk.img').exists())
        self.assertIn(('namespace', 'nbqemu-e2e123'), fake.present)

    def test_pidfd_identity_and_exit_poll_allow_owned_vm_cleanup(self):
        fake = FakeCLI()
        operations = []
        class Poll:
            def register(self, fd, events):
                operations.append(('register', fd))
            def poll(self, timeout):
                operations.append(('poll', timeout))
                return [] if timeout == 0 else [(71, 1)]
        with patch('host_runtime.run_checked', fake), \
             patch('host_runtime.os.pidfd_open', return_value=71, create=True), \
             patch('signal.pidfd_send_signal', side_effect=lambda fd, sig, info: operations.append(('signal', fd, sig))), \
             patch('host_runtime._pidfd_poll', return_value=Poll()), \
             patch('host_runtime._close_pidfd', side_effect=lambda fd: operations.append(('close', fd))), \
             patch('host_runtime.os.kill', side_effect=AssertionError('numeric PID kill is unsafe')):
            with self.vm():
                pass
        self.assertIn(('signal', 71, 15), operations)
        self.assertIn(('poll', 5000), operations)
        self.assertIn(('close', 71), operations)
        self.assertFalse(self.config.state.exists())

    def test_pidfd_open_failure_preserves_vm_recovery_evidence(self):
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake), \
             patch('host_runtime.os.pidfd_open', side_effect=ProcessLookupError, create=True), \
             patch('host_runtime.os.kill', side_effect=AssertionError('numeric PID kill is unsafe')):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertTrue((self.config.state / 'disk.img').exists())
        self.assertIn(('namespace', 'nbqemu-e2e123'), fake.present)

    def test_docker_name_replacement_after_inspect_never_removes_foreign_payload(self):
        fake = FakeCLI()
        c = self.config
        replaced = []
        def cli(argv, **kwargs):
            result = fake(argv, **kwargs)
            if argv[:3] == ['docker', 'inspect', '-f'] and argv[-1] == 'nbpayload-' + c.run_id and not replaced:
                replaced.append(True)
                fake.replace_container('nbpayload-' + c.run_id)
            return result
        with patch('host_runtime.run_checked', cli):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertTrue(replaced)
        self.assertIn(('peer', 'nbpayload-' + c.run_id), fake.present)
        self.assertTrue((c.state / 'disk.img').exists())
        self.assertFalse(any(args[:3] == ('docker', 'rm', '-f') and args[-1] == 'nbpayload-' + c.run_id
                             for args in fake.calls))

    def test_docker_name_replacement_after_inspect_never_removes_foreign_reference(self):
        fake = FakeCLI()
        c = self.config
        def cli(argv, **kwargs):
            result = fake(argv, **kwargs)
            if argv[:3] == ['docker', 'inspect', '-f'] and argv[-1] == c.peer:
                fake.replace_container(c.peer)
            if str(argv[0]).endswith('/start.sh'):
                c.fixture_work.mkdir()
                (c.fixture_work / 'owner-marker').write_text(str(c.fixture_work) + '\n')
            if str(argv[0]).endswith('/bootstrap.sh'):
                state = c.fixture_work / 'state'
                state.mkdir()
                (state / 'setup-key').write_text(SECRET)
                (state / 'pat').write_text(SECRET)
            if str(argv[0]).endswith('/stop.sh'):
                import shutil
                shutil.rmtree(c.fixture_work)
            return result
        with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False):
            with self.assertRaises(ResourceCleanupError):
                with Fixture(c):
                    pass
        self.assertIn(('peer', c.peer), fake.present)
        self.assertTrue((c.fixture_work / 'state' / 'setup-key').exists())
        self.assertFalse(any(args[:3] in [('docker', 'rm', '-f'), ('docker', 'exec', c.peer)]
                             for args in fake.calls if 'netbird' in args or 'rm' in args))

    def test_payload_replaced_after_label_validation_is_not_removed(self):
        fake = FakeCLI()
        c = self.config
        replaced = []
        def cli(argv, **kwargs):
            value = fake(argv, **kwargs)
            if argv[:3] == ['docker', 'inspect', '-f'] and argv[-1] == 'b' * 64 and not replaced:
                replaced.append(True)
                fake.replace_container('nbpayload-' + c.run_id)
            return value
        with patch('host_runtime.run_checked', cli):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertTrue(replaced)
        self.assertIn(('peer', 'nbpayload-' + c.run_id), fake.present)
        self.assertTrue((c.state / 'disk.img').exists())
        self.assertFalse(any(args[:3] == ('docker', 'rm', '-f') and args[-1] == 'nbpayload-' + c.run_id
                             for args in fake.calls))

    def test_reference_replaced_after_label_validation_is_not_removed(self):
        fake = FakeCLI()
        c = self.config
        replaced = []
        def cli(argv, **kwargs):
            value = fake(argv, **kwargs)
            if argv[:3] == ['docker', 'inspect', '-f'] and argv[-1] == 'a' * 64 and not replaced:
                replaced.append(True)
                fake.replace_container(c.peer)
            if str(argv[0]).endswith('/start.sh'):
                c.fixture_work.mkdir()
                (c.fixture_work / 'owner-marker').write_text(str(c.fixture_work) + '\n')
            if str(argv[0]).endswith('/bootstrap.sh'):
                state = c.fixture_work / 'state'
                state.mkdir()
                (state / 'setup-key').write_text(SECRET)
                (state / 'pat').write_text(SECRET)
            if str(argv[0]).endswith('/stop.sh'):
                import shutil
                shutil.rmtree(c.fixture_work)
            return value
        with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False):
            with self.assertRaises(ResourceCleanupError):
                with Fixture(c):
                    pass
        self.assertTrue(replaced)
        self.assertIn(('peer', c.peer), fake.present)
        self.assertTrue((c.fixture_work / 'state' / 'setup-key').exists())
        self.assertFalse(any(args[:3] == ('docker', 'rm', '-f') and args[-1] == c.peer
                             for args in fake.calls))

    def test_existing_gateway_payload_or_forward_rule_rejected_without_deletion(self):
        for kind, name in [('gateway', 'gw-e2e123'), ('peer', 'nbpayload-e2e123'),
                           ('rule', 'iptables -D FORWARD -i gw-e2e123 -j ACCEPT'),
                           ('rule', 'iptables -D FORWARD -o gw-e2e123 -j ACCEPT'),
                           ('rule', 'iptables -t nat -D POSTROUTING -s 192.0.2.0/24 -j MASQUERADE')]:
            with self.subTest(kind=kind, name=name):
                fake = FakeCLI()
                fake.present.add((kind, name))
                with patch('host_runtime.run_checked', fake):
                    with self.assertRaises(HostGateError):
                        with self.vm():
                            pass
                self.assertEqual(fake.present, {(kind, name)})
                self.assertFalse(any(args[:3] in [('ip', 'link', 'del'), ('docker', 'rm', '-f')]
                                     for args in fake.calls))

    def test_partial_gateway_payload_and_forward_acquisition_only_removes_own(self):
        for needle in ('link add gw-', 'docker run', 'iptables -A FORWARD'):
            with self.subTest(needle=needle):
                fake = FakeCLI()
                def cli(argv, **kwargs):
                    result = fake(argv, **kwargs)
                    if needle in ' '.join(map(str, argv)):
                        raise HostGateError('command_failed')
                    return result
                with patch('host_runtime.run_checked', cli):
                    with self.assertRaises(HostGateError):
                        with self.vm():
                            pass
                self.assertFalse(fake.present)

    def test_forward_only_leak_fails_readback(self):
        fake = FakeCLI(leak='forward')
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass

    def test_swapped_qemu_pid_never_signaled_and_preserves_recovery_state(self):
        fake = FakeCLI()
        probes = []
        with patch('host_runtime.run_checked', fake), patch('host_runtime._qemu_identity', return_value=False), \
             patch('host_runtime.os.kill', side_effect=lambda *args: probes.append(args)):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertEqual(probes, [])
        self.assertTrue((self.config.state / 'disk.img').exists())
        self.assertIn(('namespace', 'nbqemu-e2e123'), fake.present)

    def test_missing_qemu_pid_preserves_disk_and_namespace(self):
        fake = FakeCLI(qemu_pid=False)
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(ResourceCleanupError):
                with self.vm():
                    pass
        self.assertTrue((self.config.state / 'disk.img').exists())
        self.assertIn(('namespace', 'nbqemu-e2e123'), fake.present)

    def test_qemu_identity_matches_exact_exe_disk_serial_and_pidfile(self):
        from host_runtime import _qemu_identity
        proc = self.root / 'proc'
        pid = proc / '424242'
        pid.mkdir(parents=True)
        (pid / 'exe').symlink_to('/usr/bin/qemu-system-x86_64')
        args = ['qemu-system-x86_64', '-drive', f'file={self.config.state / "disk.img"},format=raw,if=virtio',
                '-chardev', f'socket,id=s0,path={self.config.state / "serial.sock"},server=on,wait=off',
                '-pidfile', str(self.config.state / 'qemu.pid')]
        (pid / 'cmdline').write_bytes(('\0'.join(args) + '\0').encode())
        self.assertTrue(self.real_identity(424242, self.config, proc_root=proc))
        (pid / 'cmdline').write_bytes(('\0'.join(args).replace('disk.img', 'other.img') + '\0').encode())
        self.assertFalse(self.real_identity(424242, self.config, proc_root=proc))
        (pid / 'cmdline').write_bytes(('\0'.join(args) + '\0').encode())
        (pid / 'exe').unlink()
        (pid / 'exe').symlink_to('/usr/bin/other-daemon')
        self.assertFalse(self.real_identity(424242, self.config, proc_root=proc))

    def test_fixture_refuses_adoption_even_with_predictable_marker(self):
        self.config.fixture_work.mkdir()
        (self.config.fixture_work / 'owner-marker').write_text(str(self.config.fixture_work) + '\n')
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises((TypeError, HostGateError)):
                with Fixture(self.config, existing=True):
                    pass
        self.assertTrue(self.config.fixture_work.exists())
        self.assertFalse(any('stop.sh' in str(args) for args in fake.calls))

    def test_foreign_replacement_peer_preserves_fixture_evidence(self):
        fake = FakeCLI()
        c = self.config
        def cli(argv, **kwargs):
            value = fake(argv, **kwargs)
            if str(argv[0]).endswith('/start.sh'):
                c.fixture_work.mkdir()
                (c.fixture_work / 'owner-marker').write_text(str(c.fixture_work) + '\n')
            if str(argv[0]).endswith('/bootstrap.sh'):
                state = c.fixture_work / 'state'
                state.mkdir()
                (state / 'setup-key').write_text(SECRET)
                (state / 'pat').write_text(SECRET)
            if str(argv[0]).endswith('/stop.sh'):
                import shutil
                shutil.rmtree(c.fixture_work)
            return value
        with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False):
            with self.assertRaises(ResourceCleanupError):
                with Fixture(c):
                    fake.replace_container(c.peer)
        self.assertIn(('peer', c.peer), fake.present)
        self.assertTrue((c.fixture_work / 'state' / 'setup-key').exists())
        self.assertFalse(any('stop.sh' in str(args) for args in fake.calls))

    def test_start_staging_failure_leaves_no_unowned_fixture_directory(self):
        fakebin = self.root / 'fakebin'
        fakebin.mkdir()
        for name, body in {
            'docker': 'exit 0',
            'curl': 'exit 0',
            'mv': 'exit 42',
        }.items():
            path = fakebin / name
            path.write_text('#!/bin/sh\n' + body + '\n')
            path.chmod(0o700)
        fixture_root = self.root / 'fixtures'
        env = os.environ | {'PATH': str(fakebin) + os.pathsep + os.environ['PATH'],
                            'FIXTURE_ROOT': str(fixture_root), 'FIXTURE_RUN_ID': 'nbfixture-test'}
        result = subprocess.run(['bash', str(ROOT / 'fixtures/upstream/start.sh')], env=env,
                                cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((fixture_root / 'nbfixture-test').exists())
        self.assertEqual(list(fixture_root.iterdir()), [])

    def test_independent_cleanup_rejects_forward_only_rule(self):
        fakebin = self.root / 'fakebin'
        fakebin.mkdir()
        for name, body in {
            'ip': 'exit 1',
            'docker': 'exit 0',
            'iptables-save': 'printf -- "-A FORWARD -i gw-e2e000123 -j ACCEPT\\n"',
        }.items():
            path = fakebin / name
            path.write_text('#!/bin/sh\n' + body + '\n')
            path.chmod(0o700)
        env = os.environ | {'PATH': str(fakebin) + os.pathsep + os.environ['PATH'],
                            'RUNNER_TEMP': str(self.root), 'GITHUB_RUN_ID': '000123'}
        self.assertIn('-A FORWARD -i gw-e2e000123', subprocess.run([str(fakebin / 'iptables-save')],
                      stdout=subprocess.PIPE, text=True, timeout=5).stdout)
        for github_id, run_id in [('000123', 'e2e000123'), ('123', 'e2e123')]:
            with self.subTest(github_id=github_id):
                env['GITHUB_RUN_ID'] = github_id
                (fakebin / 'iptables-save').write_text(
                    '#!/bin/sh\nprintf -- "-A FORWARD -i gw-' + run_id + ' -j ACCEPT\\n"\n')
                result = subprocess.run(['bash', str(ROOT / 'verify-cleanup.sh'), 'x86_64'], env=env,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
                self.assertNotEqual(result.returncode, 0, repr((result.stdout, result.stderr)))
                self.assertIn('LEAK: firewall', result.stderr)

    def test_bootstrap_does_not_pass_generated_password_or_pat_in_argv(self):
        fakebin = self.root / 'fakebin'
        fakebin.mkdir()
        for name, body in {
            'openssl': 'printf SYNTHETIC-PRIVATE-KEY',
            'sleep': 'exit 0',
            'python3': 'printf "python:%s\\n" "$*" >> "$ARGV_LOG"\nexec "$REAL_PYTHON" "$@"',
            'curl': ('printf "curl:%s\\n" "$*" >> "$ARGV_LOG"\n'
                     'case " $* " in\n'
                     '  *"/api/instance"*) printf "{\\"setup_required\\": true}";;\n'
                     '  *"/api/setup-keys"*) printf "{\\"type\\":\\"reusable\\",\\"usage_limit\\":2,\\"key\\":\\"SYNTHETIC-PRIVATE-KEY\\"}";;\n'
                     '  *"/api/setup"*) printf "{\\"personal_access_token\\":\\"nbp_SYNTHETIC-PAT\\"}";;\n'
                     'esac'),
        }.items():
            path = fakebin / name
            path.write_text('#!/bin/sh\n' + body + '\n')
            path.chmod(0o700)
        state = self.root / 'state'
        trace = self.root / 'argv.log'
        import sys
        env = os.environ | {'PATH': str(fakebin) + os.pathsep + os.environ['PATH'],
                            'ARGV_LOG': str(trace), 'REAL_PYTHON': sys.executable,
                            'NETBIRD_URL': 'http://127.0.0.1'}
        result = subprocess.run(['bash', str(ROOT / 'fixtures/upstream/bootstrap.sh'), str(state)],
                                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=15)
        self.assertEqual(result.returncode, 0, 'bootstrap failed with fake API')
        self.assertNotIn('SYNTHETIC-PRIVATE-KEY', trace.read_text() + result.stdout + result.stderr)
        self.assertNotIn('nbp_SYNTHETIC-PAT', trace.read_text() + result.stdout + result.stderr)
        self.assertTrue(all(line.startswith('curl:-q ') for line in trace.read_text().splitlines()
                            if line.startswith('curl:')))
        self.assertEqual((state / 'setup-key').read_text(), 'SYNTHETIC-PRIVATE-KEY')
        self.assertEqual((state / 'pat').stat().st_mode & 0o777, 0o600)

    def test_selection_mismatch_or_missing_fails_before_external_mutation(self):
        apk = self.root / 'candidate.apk'
        apk.write_bytes(b'candidate')
        self.env['VERSION_UPGRADE_APK'] = str(apk)
        provenance = {'arch': 'x86_64', 'base_commit': 'a' * 40, 'before_source': 'explicit',
                      'live_master_sha': 'b' * 40, 'base_package_version': '0.82.0',
                      'base_package_release': '1', 'baseline_apk_sha256': 'c' * 64,
                      'baked_baseline_apk_sha256': 'd' * 64, 'netbird_package_version': '0.84.0',
                      'netbird_package_release': '1', 'netbird_apk_sha256': hashlib.sha256(b'candidate').hexdigest(),
                      'upgrade_apk_sha256': hashlib.sha256(b'candidate').hexdigest(),
                      'guest_image': {'sha256': hashlib.sha256(self.image.read_bytes()).hexdigest()},
                      'pr_commit': 'e' * 40}
        (self.root / 'provenance.json').write_text(json.dumps(provenance))
        selection = {'mode': 'version_upgrade', 'base_sha': 'a' * 40, 'head_sha': 'e' * 40,
                     'live_master_sha': 'b' * 40, 'before_source': 'explicit', 'base_version': '0.82.0',
                     'base_release': '1', 'candidate_version': '0.84.0', 'candidate_release': '1'}
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(HostGateError):
                RunConfig.from_env('x86_64', self.image, self.env)
            for field, altered in [('base_sha', 'f' * 40), ('head_sha', 'f' * 40),
                                   ('live_master_sha', 'f' * 40), ('before_source', 'live_master'),
                                   ('base_version', '0.81.0'), ('base_release', '2'),
                                   ('candidate_version', '0.83.0'), ('candidate_release', '2')]:
                with self.subTest(field=field):
                    (self.root / 'selection.json').write_text(json.dumps(selection | {field: altered}))
                    with self.assertRaises(HostGateError):
                        RunConfig.from_env('x86_64', self.image, self.env)
            (self.root / 'selection.json').write_text(json.dumps(selection))
            self.assertEqual(RunConfig.from_env('x86_64', self.image, self.env).base_commit, 'a' * 40)
            # Matching malformed heads and duplicate selection keys remain invalid.
            (self.root / 'selection.json').write_text(json.dumps(selection | {'head_sha': 'bad'}))
            (self.root / 'provenance.json').write_text(json.dumps(provenance | {'pr_commit': 'bad'}))
            with self.assertRaises(HostGateError):
                RunConfig.from_env('x86_64', self.image, self.env)
            (self.root / 'provenance.json').write_text(json.dumps(provenance))
            (self.root / 'selection.json').write_text(json.dumps(selection)[:-1] + ',"head_sha":"f' + 'f'*39 + '"}')
            with self.assertRaises(HostGateError):
                RunConfig.from_env('x86_64', self.image, self.env)
        self.assertFalse(fake.calls)


if __name__ == '__main__':
    unittest.main()
