"""Host resource contract tests; only external CLI commands are faked."""
import hashlib
import io
import gzip
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

from host_runtime import (Fixture, GuestVM, HostGateError, ResourceCleanupError,
                          RunConfig, RunMode, _rule_present, run_checked)

SECRET = 'SYNTHETIC-PRIVATE-KEY'


class FakeCLI:
    def __init__(self, fail_at=None, leak=None, qemu_pid=True, canonical_ctstate=False):
        self.calls = []
        self.environments = []
        self.fail_at = fail_at
        self.leak = leak
        self.qemu_pid = qemu_pid
        self.canonical_ctstate = canonical_ctstate
        self.present = set()
        self.labels = {}
        self.container_ids = {}
        self.id_labels = {}

    def replace_container(self, name):
        """Simulate a foreign container taking the same mutable Docker name."""
        self.id_labels.pop(self.container_ids.get(name, ''), None)
        self.container_ids[name] = 'f' * 64
        self.labels[name] = 'foreign'
        self.id_labels['f' * 64] = 'foreign'
        self.present.add(('peer', name))

    def __call__(self, argv, *, env=None, timeout=30, capture_private=True):
        args = tuple(str(x) for x in argv)
        self.calls.append(args)
        self.environments.append((args, dict(env) if env is not None else None))
        line = ' '.join(args)
        if self.fail_at and self.fail_at in line:
            raise HostGateError('command_failed')
        if self.qemu_pid and '-pidfile' in args:
            Path(args[args.index('-pidfile') + 1]).write_text('424242')
        if args[:2] == ('iptables', '-A') or args[:4] == ('iptables', '-t', 'nat', '-A'):
            self.present.add(('rule', ' '.join(args).replace(' -A ', ' -D ')))
        if args[:2] == ('iptables', '-D') or args[:4] == ('iptables', '-t', 'nat', '-D'):
            if self.leak != 'forward' or ' FORWARD ' not in line:
                self.present.discard(('rule', ' '.join(args)))
        if args == ('iptables-save',):
            lines = []
            for kind, value in self.present:
                if kind != 'rule':
                    continue
                if isinstance(value, str):
                    rule = value.replace(' -D ', ' -A ').split()
                    if rule[:3] == ['iptables', '-t', 'nat']:
                        rule = rule[3:]
                    else:
                        rule = rule[1:]
                    if self.canonical_ctstate:
                        rule = [word.replace('ESTABLISHED,RELATED', 'RELATED,ESTABLISHED')
                                for word in rule]
                    lines.append(' '.join(rule))
            return '\n'.join(lines)
        if args[:3] == ('ip', 'netns', 'add'):
            self.present.add(('namespace', args[3]))
        if args[:3] == ('ip', 'netns', 'del') and self.leak != 'namespace':
            self.present.discard(('namespace', args[3]))
        if args[:3] == ('ip', 'link', 'add'):
            self.present.add(('gateway', args[3]))
        if args[:3] == ('ip', 'link', 'del') and self.leak != 'gateway':
            self.present.discard(('gateway', args[3]))
        if args[:3] == ('docker', 'rm', '-f') and self.leak != 'peer':
            target = args[3]
            name = next((name for name, cid in self.container_ids.items() if cid == target), target)
            if ('peer', name) not in self.present or (target != name and self.container_ids.get(name) != target):
                raise HostGateError('command_failed')
            self.present.discard(('peer', name))
            self.id_labels.pop(self.container_ids.pop(name, ''), None)
            self.labels.pop(name, None)
        if args[:2] == ('docker', 'run'):
            name = args[args.index('--name') + 1]
            self.present.add(('peer', name))
            token = args[args.index('--label') + 1].split('=', 1)[1] if '--label' in args else ''
            self.labels[name] = token
            container_id = ('b' if name.startswith('nbpayload-') else 'a') * 64
            self.container_ids[name] = container_id
            self.id_labels[container_id] = token
        if args[:4] == ('ip', '-o', 'link', 'show'):
            return '\n'.join(x + ': <UP>' for kind, x in self.present if kind == 'gateway')
        if args[:4] == ('docker', 'ps', '-a', '--format'):
            return '\n'.join(x for kind, x in self.present if kind == 'peer')
        if args[:3] == ('sysctl', '-n', 'net.ipv4.ip_forward'):
            return '0'
        if args[:3] == ('ip', 'netns', 'list'):
            return '\n'.join(x for kind, x in self.present if kind == 'namespace')
        if args[:3] == ('ip', 'link', 'show'):
            return 'present' if ('gateway', args[3]) in self.present else ''
        if args[:3] == ('docker', 'inspect', '-f'):
            selector = args[3]
            target = args[-1]
            if selector == '{{.Id}}':
                return self.container_ids.get(target, '')
            if 'netbird.e2e.owner' in selector:
                if target in self.id_labels:
                    return self.id_labels[target]
                return self.labels.get(target, '')
            return 'true' if ('peer', target) in self.present else ''
        if args[:2] == ('docker', 'exec') and len(args[2]) == 64 and args[2] not in self.container_ids.values():
            raise HostGateError('command_failed')
        if args[:2] == ('ip', 'route'):
            return '1.1.1.1 via 10.0.0.1 dev eth0 src 10.0.0.2'
        if args[:2] == ('docker', 'exec') and args[2] in ('nbref-e2e123', 'a' * 64) and 'status' in args:
            return ('Management: Connected\nSignal: Connected\nNetBird IP: 100.64.0.2\n'
                    'Daemon version: 0.84.0\n')
        return ''


class ExitingPidfdPoll:
    def register(self, fd, events):
        self.fd = fd

    def poll(self, timeout):
        return [] if timeout == 0 else [(self.fd, 1)]


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.image = self.root / 'image.gz'
        self.image.write_bytes(gzip.compress(b'image'))
        self.env = {'NETBIRD_TEST_VERSION': '0.84.0', 'RUNNER_TEMP': str(self.root),
                    'GITHUB_RUN_ID': '123'}
        for target, result in (('host_runtime.platform.machine', 'x86_64'),
                               ('host_runtime.os.geteuid', 0)):
            patcher = patch(target, return_value=result)
            patcher.start()
            self.addCleanup(patcher.stop)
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
        def stop_fake_process(pid, sig):
            if sig == 0:
                raise ProcessLookupError()
        patcher = patch('host_runtime.os.kill', side_effect=stop_fake_process)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_inherited_baseline_never_selects_old_fixture_in_fresh_or_conffile(self):
        self.env['BASELINE_VERSION'] = '0.82.0'
        fresh = RunConfig.from_env('x86_64', self.image, self.env)
        self.assertEqual((fresh.mode, fresh.fixture_version), (RunMode.FRESH, '0.84.0'))
        apk = self.root / 'new.apk'
        apk.write_bytes(b'candidate')
        self.env['CONFFILE_UPGRADE_APK'] = str(apk)
        conffile = RunConfig.from_env('x86_64', self.image, self.env)
        self.assertEqual((conffile.mode, conffile.fixture_version), (RunMode.CONFFILE, '0.84.0'))

    def test_historical_requires_exact_pinned_provenance_and_apk_digest(self):
        apk = self.root / 'new.apk'
        apk.write_bytes(b'candidate')
        self.env['VERSION_UPGRADE_APK'] = str(apk)
        provenance = {'arch': 'x86_64', 'pr_commit': 'e' * 40,
                      'base_commit': 'a' * 40, 'before_source': 'explicit',
                      'live_master_sha': 'b' * 40,
                      'base_package_version': '0.82.0', 'base_package_release': '1',
                      'baseline_apk_sha256': 'c' * 64, 'baked_baseline_apk_sha256': 'd' * 64,
                      'netbird_package_version': '0.84.0', 'netbird_package_release': '1',
                      'netbird_apk_sha256': hashlib.sha256(b'candidate').hexdigest(),
                      'guest_image': {'sha256': hashlib.sha256(self.image.read_bytes()).hexdigest()},
                      'upgrade_apk_sha256': hashlib.sha256(b'candidate').hexdigest()}
        (self.root / 'provenance.json').write_text(json.dumps(provenance))
        (self.root / 'selection.json').write_text(json.dumps({
            'mode': 'version_upgrade', 'base_sha': 'a' * 40, 'head_sha': 'e' * 40,
            'before_source': 'explicit', 'live_master_sha': 'b' * 40,
            'base_version': '0.82.0', 'base_release': '1',
            'candidate_version': '0.84.0', 'candidate_release': '1'}))
        config = RunConfig.from_env('x86_64', self.image, self.env)
        self.assertEqual((config.mode, config.fixture_version, config.base_commit),
                         (RunMode.VERSION, '0.82.0', 'a' * 40))
        apk.write_bytes(b'wrong')
        with self.assertRaises(HostGateError) as error:
            RunConfig.from_env('x86_64', self.image, self.env)
        self.assertEqual(error.exception.reason, 'candidate_apk_mismatch')
        self.assertNotIn(SECRET, repr(error.exception))
        apk.write_bytes(b'candidate')
        for field, value in (('before_source', 'live_master'), ('arch', 'arm64'),
                             ('guest_image', {'sha256': 'e' * 64}),
                             ('baseline_apk_sha256', SECRET),
                             ('base_package_version', '0.85.0')):
            with self.subTest(field=field):
                changed = provenance | {field: value}
                (self.root / 'provenance.json').write_text(json.dumps(changed))
                with self.assertRaises(HostGateError) as invalid:
                    RunConfig.from_env('x86_64', self.image, self.env)
                self.assertEqual(invalid.exception.reason, 'upgrade_provenance_invalid')

    def test_live_master_default_requires_equal_pinned_sha_and_matching_selection(self):
        apk = self.root / 'new.apk'
        apk.write_bytes(b'candidate')
        self.env['VERSION_UPGRADE_APK'] = str(apk)
        provenance = {'arch': 'x86_64', 'base_commit': 'a' * 40,
                      'pr_commit': 'e' * 40, 'before_source': 'live_master',
                      'live_master_sha': 'a' * 40, 'base_package_version': '0.82.0',
                      'base_package_release': '1', 'baseline_apk_sha256': 'c' * 64,
                      'baked_baseline_apk_sha256': 'd' * 64,
                      'netbird_package_version': '0.84.0', 'netbird_package_release': '1',
                      'netbird_apk_sha256': hashlib.sha256(b'candidate').hexdigest(),
                      'upgrade_apk_sha256': hashlib.sha256(b'candidate').hexdigest(),
                      'guest_image': {'sha256': hashlib.sha256(self.image.read_bytes()).hexdigest()}}
        selection = {'mode': 'version_upgrade', 'base_sha': 'a' * 40,
                     'head_sha': 'e' * 40, 'before_source': 'live_master',
                     'live_master_sha': 'a' * 40, 'base_version': '0.82.0',
                     'base_release': '1', 'candidate_version': '0.84.0',
                     'candidate_release': '1'}
        (self.root / 'provenance.json').write_text(json.dumps(provenance))
        (self.root / 'selection.json').write_text(json.dumps(selection))
        config = RunConfig.from_env('x86_64', self.image, self.env)
        self.assertEqual((config.base_commit, config.fixture_version), ('a' * 40, '0.82.0'))
        for changed_provenance, changed_selection in (
            ({'live_master_sha': 'b' * 40}, {'live_master_sha': 'b' * 40}),
            ({}, {'before_source': 'explicit'}),
            ({'before_source': 'unexpected'}, {'before_source': 'unexpected'}),
        ):
            with self.subTest(provenance=changed_provenance, selection=changed_selection):
                (self.root / 'provenance.json').write_text(json.dumps(provenance | changed_provenance))
                (self.root / 'selection.json').write_text(json.dumps(selection | changed_selection))
                with self.assertRaises(HostGateError) as error:
                    RunConfig.from_env('x86_64', self.image, self.env)
                self.assertEqual(error.exception.reason, 'upgrade_provenance_invalid')

    def test_bad_preflight_has_no_external_effects(self):
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            for target, result, reason in [('host_runtime.platform.machine', 'aarch64', 'architecture_mismatch'),
                                           ('host_runtime.os.geteuid', 1000, 'root_required')]:
                with self.subTest(reason=reason), patch(target, return_value=result):
                    with self.assertRaises(HostGateError) as cm:
                        RunConfig.from_env('x86_64', self.image, self.env)
                    self.assertEqual(cm.exception.reason, reason)
            self.image.write_bytes(b'')
            with self.assertRaises(HostGateError) as cm:
                RunConfig.from_env('x86_64', self.image, self.env)
            self.assertEqual(cm.exception.reason, 'image_missing')
        self.assertFalse(fake.calls)

    def test_existing_fixture_directory_rejected_before_io(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        config.fixture_work.mkdir()
        (config.fixture_work / 'owner-marker').write_text(str(config.fixture_work) + '\n')
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(HostGateError) as cm:
                Fixture(config).__enter__()
            self.assertEqual(cm.exception.reason, 'fixture_already_exists')
            self.assertFalse(fake.calls)
        self.assertTrue(config.fixture_work.exists())

    def test_preexisting_tunnel_rejected_without_mutation(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with patch('host_runtime.host_link_exists', return_value=True):
                with self.assertRaises(HostGateError) as cm:
                    Fixture(config).__enter__()
        self.assertEqual(cm.exception.reason, 'preexisting_tunnel')
        self.assertFalse(fake.calls)


class ResourceTests(ConfigTests):
    def test_checked_command_never_embeds_private_output_or_argv_in_exception(self):
        import subprocess
        failure = subprocess.CalledProcessError(1, ['bad', SECRET], SECRET, SECRET)
        with patch('host_runtime.subprocess.run', side_effect=failure):
            try:
                run_checked(['bad', SECRET], env={}, timeout=1)
            except HostGateError as exc:
                self.assertEqual(exc.reason, 'command_failed')
                self.assertNotIn(SECRET, repr(exc) + str(exc) + repr(exc.__context__) + repr(exc.__cause__))
            else:
                self.fail('expected fixed error')

    def test_fixture_adapters_ignore_inherited_upgrade_proxy_and_credentials(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        captured = {}
        hostile = {'VERSION_UPGRADE_APK': '/nonexistent/ambient.apk',
                   'UPGRADE_APK': '/nonexistent/other.apk',
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'HTTP_PROXY': 'http://synthetic-proxy.invalid',
                   'ALL_PROXY': 'http://synthetic-proxy.invalid',
                   'NO_PROXY': 'synthetic.invalid',
                   'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign',
                   'DOCKER_CONFIG': str(self.root / 'foreign-docker-credentials'),
                   'SYNTHETIC_CREDENTIAL': SECRET}
        def cli(argv, **kwargs):
            name = Path(str(argv[0])).name
            if name in ('start.sh', 'bootstrap.sh', 'stop.sh'):
                captured[name] = kwargs.get('env')
            result = fake(argv, **kwargs)
            if name == 'start.sh':
                config.fixture_work.mkdir()
                (config.fixture_work / 'owner-marker').write_text(str(config.fixture_work) + '\n')
            if name == 'bootstrap.sh':
                state = config.fixture_work / 'state'
                state.mkdir()
                (state / 'setup-key').write_text(SECRET)
                (state / 'pat').write_text(SECRET)
            if name == 'stop.sh':
                import shutil
                shutil.rmtree(config.fixture_work)
            return result
        with patch.dict(os.environ, hostile), patch('host_runtime.run_checked', cli), \
             patch('host_runtime.host_link_exists', return_value=False):
            with Fixture(config) as fixture:
                self.assertEqual(fixture.peer_ip, '100.64.0.2')
        self.assertEqual(set(captured), {'start.sh', 'bootstrap.sh', 'stop.sh'})
        for name, env in captured.items():
            with self.subTest(adapter=name):
                self.assertIsNotNone(env)
                self.assertFalse(set(hostile) & set(env))
                self.assertEqual(env['PATH'], '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
                self.assertEqual(env['HOME'], str(config.fixture_work.parent))
                self.assertEqual(env['LANG'], 'C')
        self.assertEqual(set(captured['start.sh']),
                         {'PATH', 'HOME', 'LANG', 'FIXTURE_ROOT', 'FIXTURE_RUN_ID',
                          'NETBIRD_FIXTURE_REF', 'NETBIRD_SERVER_VERSION'})
        self.assertEqual(set(captured['bootstrap.sh']), {'PATH', 'HOME', 'LANG', 'NETBIRD_URL'})
        self.assertEqual(set(captured['stop.sh']), {'PATH', 'HOME', 'LANG'})
        self.assertEqual(captured['start.sh']['NETBIRD_FIXTURE_REF'], 'v0.84.0')
        self.assertEqual(captured['start.sh']['NETBIRD_SERVER_VERSION'], '0.84.0')
        self.assertEqual(captured['bootstrap.sh']['NETBIRD_URL'], 'http://10.0.0.2')
        docker_calls = [(args, env) for args, env in fake.environments if args[0] == 'docker']
        self.assertTrue(any(args[:2] == ('docker', 'run') for args, _ in docker_calls))
        self.assertTrue(any(args[:3] == ('docker', 'rm', '-f') for args, _ in docker_calls))
        self.assertTrue(any(args[:2] == ('docker', 'inspect') for args, _ in docker_calls))
        for args, env in docker_calls:
            with self.subTest(docker=args[:3]):
                self.assertEqual(env, {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                       'HOME': str(config.fixture_work.parent), 'LANG': 'C'})
        self.assertFalse(config.fixture_work.exists())

    def test_real_stop_adapter_uses_private_environment_and_removes_owned_fixture(self):
        import host_runtime
        config = RunConfig.from_env('x86_64', self.image, self.env)
        work = config.fixture_work
        work.mkdir()
        (work / 'owner-marker').write_text(str(work) + '\n')
        (work / 'docker-compose.yml').write_text('services: {}\n')
        (work / 'compose.ci.yml').write_text('services: {}\n')
        fake_bin = self.root / 'fakebin'
        fake_bin.mkdir()
        trace = self.root / 'docker-env'
        argv_trace = self.root / 'docker-args'
        docker = fake_bin / 'docker'
        docker.write_text('#!/bin/sh\n/usr/bin/env > ' + shlex.quote(str(trace)) + '\n'
                          'printf "%s\\n" "$*" > ' + shlex.quote(str(argv_trace)) + '\n'
                          'printf "%s\\n" "' + SECRET + '"\n'
                          'printf "%s\\n" "' + SECRET + '" >&2\n')
        docker.chmod(0o700)
        real_env = host_runtime.fixture_command_env
        def test_env(c, **explicit):
            value = real_env(c, **explicit)
            # Substitute only the external docker binary; keep production's
            # allowlist and all other subprocess semantics intact.
            return value | {'PATH': str(fake_bin) + ':' + value['PATH']}
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(self.root / 'creds'),
                   'VERSION_UPGRADE_APK': '/nonexistent/ambient.apk',
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': SECRET,
                   'PATH': str(fake_bin) + ':/usr/bin:/bin'}
        fixture = Fixture(config)
        fixture.started = True
        output = io.StringIO()
        with patch.dict(os.environ, hostile), \
             patch('host_runtime.fixture_command_env', side_effect=test_env), \
             redirect_stdout(output), redirect_stderr(output):
            self.assertFalse(fixture._cleanup())
        self.assertFalse(work.exists())
        self.assertTrue(trace.is_file())
        child = dict(line.split('=', 1) for line in trace.read_text().splitlines())
        self.assertEqual(set(child), {'PATH', 'HOME', 'LANG', 'PWD', 'SHLVL', '_'})
        self.assertFalse(set(hostile) - {'PATH'} & set(child))
        self.assertEqual(child['HOME'], str(config.fixture_work.parent))
        self.assertIn('down --volumes --remove-orphans', argv_trace.read_text())
        self.assertNotIn(SECRET, output.getvalue())

    def test_fixture_acquisition_failure_stops_only_owned_work_and_reads_back(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(fail_at='bootstrap.sh')
        def cli(argv, **kwargs):
            if str(argv[0]).endswith('/start.sh'):
                config.fixture_work.mkdir()
                (config.fixture_work / 'owner-marker').write_text(str(config.fixture_work) + '\n')
            if str(argv[0]).endswith('/stop.sh'):
                import shutil
                shutil.rmtree(config.fixture_work)
            return fake(argv, **kwargs)
        with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False):
            with self.assertRaises(HostGateError):
                with Fixture(config):
                    self.fail('failed fixture was entered')
        commands = [' '.join(x) for x in fake.calls]
        self.assertTrue(any('start.sh' in x for x in commands))
        self.assertTrue(any('stop.sh' in x for x in commands))
        self.assertFalse(config.fixture_work.exists())

    def test_fixture_peer_is_removed_before_server_and_tunnel_read_back(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        # The external start/bootstrap adapters create these private files.
        def cli(argv, **kwargs):
            result = fake(argv, **kwargs)
            if str(argv[0]).endswith('/start.sh'):
                config.fixture_work.mkdir()
                (config.fixture_work / 'owner-marker').write_text(str(config.fixture_work) + '\n')
            if str(argv[0]).endswith('/bootstrap.sh'):
                state = config.fixture_work / 'state'
                state.mkdir()
                (state / 'setup-key').write_text(SECRET)
                (state / 'pat').write_text(SECRET)
            if str(argv[0]).endswith('/stop.sh'):
                import shutil
                shutil.rmtree(config.fixture_work)
            return result
        with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False):
            with Fixture(config) as fixture:
                self.assertEqual(fixture.peer_ip, '100.64.0.2')
            lines = [' '.join(x) for x in fake.calls]
        self.assertLess(next(i for i, x in enumerate(lines) if 'netbird down' in x),
                        next(i for i, x in enumerate(lines) if 'docker rm -f' in x))
        self.assertLess(next(i for i, x in enumerate(lines) if 'docker rm -f' in x),
                        next(i for i, x in enumerate(lines) if 'stop.sh' in x))
        self.assertNotIn(SECRET, repr(fake.calls))

    def test_reference_status_retries_transient_errors_but_fails_closed_at_bound(self):
        for fail_count, succeeds in ((1, True), (60, False)):
            with self.subTest(fail_count=fail_count):
                config = RunConfig.from_env('x86_64', self.image, self.env)
                fake = FakeCLI()
                status_attempts = []
                def cli(argv, **kwargs):
                    if str(argv[0]).endswith('/start.sh'):
                        config.fixture_work.mkdir()
                        (config.fixture_work / 'owner-marker').write_text(str(config.fixture_work) + '\n')
                    if str(argv[0]).endswith('/bootstrap.sh'):
                        state = config.fixture_work / 'state'
                        state.mkdir()
                        (state / 'setup-key').write_text(SECRET)
                        (state / 'pat').write_text(SECRET)
                    if str(argv[0]).endswith('/stop.sh'):
                        import shutil
                        shutil.rmtree(config.fixture_work)
                    if argv[:2] == ['docker', 'exec'] and argv[-2:] == ['netbird', 'status']:
                        status_attempts.append(argv)
                        if len(status_attempts) <= fail_count:
                            raise HostGateError('command_failed:' + SECRET)
                    return fake(argv, **kwargs)
                with patch('host_runtime.run_checked', cli), patch('host_runtime.host_link_exists', return_value=False), patch('host_runtime.time.sleep'):
                    if succeeds:
                        with Fixture(config) as fixture:
                            self.assertEqual(fixture.peer_ip, '100.64.0.2')
                    else:
                        with self.assertRaises(HostGateError) as error:
                            with Fixture(config):
                                self.fail('unready reference admitted')
                        self.assertEqual(error.exception.reason, 'reference_enrollment_failed')
                        self.assertIsNone(error.exception.__context__)
                    self.assertEqual(len(status_attempts), 2 if succeeds else 60)
                self.assertFalse(config.fixture_work.exists())

    def test_vm_reverse_cleanup_after_each_acquisition_failure(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        for failure in ('netns add', 'tuntap add', 'link add gw-', 'iptables -t nat -A',
                        'docker run', 'qemu-system-x86_64'):
            with self.subTest(failure=failure):
                fake = FakeCLI(fail_at=failure)
                with patch('host_runtime.run_checked', fake):
                    with self.assertRaises((HostGateError, ResourceCleanupError)):
                        with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                            pass
                if failure == 'qemu-system-x86_64':
                    # No trustworthy PID after a failed launch: keep recovery evidence.
                    self.assertEqual(fake.present, {('namespace', 'nbqemu-e2e123')})
                    self.assertTrue((config.state / 'disk.img').exists())
                else:
                    self.assertFalse(fake.present, fake.present)
                    self.assertFalse(config.state.exists())

    def test_canonical_conntrack_inventory_matches_only_exact_owned_rule(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        owned = ('-A FORWARD -o gw-e2e123 -m conntrack --ctstate RELATED,ESTABLISHED '
                 '-m comment --comment openwrt-netbird-e2e-e2e123 -j ACCEPT')
        self.assertTrue(_rule_present(owned, config, 2))
        for inventory in (
            owned.replace('--comment openwrt-netbird-e2e-e2e123', '--comment foreign'),
            owned.replace('-o gw-e2e123', '-o gw-foreign'),
            owned.replace('RELATED,ESTABLISHED', 'RELATED,NEW'),
            owned.replace(' -m comment --comment openwrt-netbird-e2e-e2e123', ''),
        ):
            with self.subTest(inventory=inventory):
                self.assertFalse(_rule_present(inventory, config, 2))
        with self.assertRaises(HostGateError):
            _rule_present(owned + ' "', config, 2)

    def test_vm_cleanup_deletes_canonicalized_owned_conntrack_rule_and_reads_back(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(canonical_ctstate=True)
        with patch('host_runtime.run_checked', fake), \
             GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
            pass
        delete = ('iptables', '-D', 'FORWARD', '-o', 'gw-e2e123', '-m', 'conntrack',
                  '--ctstate', 'ESTABLISHED,RELATED', '-m', 'comment', '--comment',
                  'openwrt-netbird-e2e-e2e123', '-j', 'ACCEPT')
        self.assertIn(delete, fake.calls)
        self.assertFalse(fake.present)
        self.assertEqual(fake.calls[-1], ('iptables-save',))

    def test_vm_cleanup_does_not_delete_foreign_same_gateway_without_owner_tag(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(canonical_ctstate=True)
        foreign = ('rule', ('iptables -D FORWARD -o gw-e2e123 -m conntrack '
                            '--ctstate ESTABLISHED,RELATED -m comment --comment foreign -j ACCEPT'))
        with patch('host_runtime.run_checked', fake), \
             GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
            fake.present.add(foreign)
        self.assertIn(foreign, fake.present)
        self.assertFalse(any(call[:3] == ('iptables', '-D', 'FORWARD') and 'foreign' in call
                             for call in fake.calls))

    def test_vm_cleanup_fails_closed_when_firewall_inventory_is_unparseable(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(canonical_ctstate=True)
        cleaning = False
        def cli(argv, **kwargs):
            if cleaning and argv == ['iptables-save']:
                return '-A FORWARD "unterminated'
            return fake(argv, **kwargs)
        with patch('host_runtime.run_checked', cli), self.assertRaises(ResourceCleanupError):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                cleaning = True
        self.assertFalse(any(call[:2] == ('iptables', '-D') for call in fake.calls))

    def test_vm_one_tap_and_read_only_share_without_secret_in_arguments(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                pass
        qemu = next(args for args in fake.calls if 'qemu-system-x86_64' in args)
        self.assertEqual(qemu.count('-netdev'), 1)
        self.assertIn('local,id=e2e,path=' + str(config.state / 'config') + ',security_model=none,readonly=on', qemu)
        self.assertNotIn('user', ' '.join(qemu))
        self.assertNotIn(SECRET, repr(fake.calls))

    def test_guest_share_imports_all_modules_from_owned_config_not_ambient_paths(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        foreign = self.root / 'foreign'
        foreign.mkdir()
        (foreign / 'guest_status_json.py').write_text('raise RuntimeError("untrusted module")\n')
        (foreign / 'rogue.py').write_text('raise RuntimeError("untrusted module")\n')
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                share = config.state / 'config'
                modules = ('guest_e2e', 'guest_checks', 'guest_proof', 'guest_status_json')
                result = subprocess.run(
                    [sys.executable, '-I', '-B', '-c',
                     'import importlib, pathlib, sys; '
                     'share = pathlib.Path(sys.argv[1]).resolve(); '
                     'sys.path.insert(0, str(share)); '
                     'modules = [importlib.import_module(name) for name in sys.argv[2:]]; '
                     'assert all(pathlib.Path(module.__file__).resolve().parent == share '
                     'for module in modules)', str(share), *modules],
                    cwd=foreign,
                    env={**os.environ, 'PYTHONPATH': str(foreign)},
                    capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual({path.name for path in share.glob('*.py')},
                                 {name + '.py' for name in modules})
                first = (share / 'guest_e2e.py').stat()
                for name in modules:
                    copied = (share / (name + '.py')).stat()
                    self.assertEqual((copied.st_mode & 0o777, copied.st_uid, copied.st_gid),
                                     (first.st_mode & 0o777, first.st_uid, first.st_gid))
        self.assertFalse(config.state.exists())
        self.assertFalse(fake.present)

    def test_payload_docker_creation_identity_and_cleanup_share_isolated_daemon(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(self.root / 'docker-secret'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': SECRET}
        with patch.dict(os.environ, hostile), patch('host_runtime.run_checked', fake):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2',
                         peer_ip='100.64.0.2'):
                pass
        docker_calls = [(args, env) for args, env in fake.environments if args[0] == 'docker']
        self.assertTrue(any(args[:2] == ('docker', 'run') for args, _ in docker_calls))
        self.assertTrue(any(args[:3] == ('docker', 'rm', '-f') for args, _ in docker_calls))
        self.assertTrue(any(args[:2] == ('docker', 'inspect') for args, _ in docker_calls))
        for args, env in docker_calls:
            with self.subTest(docker=args[:3]):
                self.assertEqual(env, {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                                       'HOME': str(config.fixture_work.parent), 'LANG': 'C'})
        self.assertFalse(config.state.exists())

    def test_guest_share_has_distinct_proof_and_warmup_paths(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        with patch('host_runtime.run_checked', fake):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                names = ('p2p', 'relay', 'upgrade-p2p', 'upgrade-relay',
                         'server-p2p', 'server-relay')
                paths = [config.state / 'config' / (name + '-nonce') for name in names]
                nonces = [path.read_text().strip() for path in paths]
                docroot = config.state / 'payload'
                exposed = names + ('warmup',)
                self.assertFalse(docroot.is_symlink())
                self.assertEqual(docroot.stat().st_mode & 0o777, 0o700)
                self.assertEqual({entry.name for entry in docroot.iterdir()},
                                 {name + '-nonce' for name in exposed})
                for name in exposed:
                    path = docroot / (name + '-nonce')
                    self.assertFalse(path.is_symlink())
                    self.assertTrue(path.is_file())
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    self.assertEqual((path.stat().st_uid, path.stat().st_gid),
                                     (docroot.stat().st_uid, docroot.stat().st_gid))
                self.assertEqual(len(set(nonces + [(docroot / 'warmup-nonce').read_text().strip()])), 7)
                self.assertTrue(all((docroot / (name + '-nonce')).read_text().strip() == nonce
                                    for name, nonce in zip(names, nonces)))
                self.assertEqual((config.state / 'config' / 'setup-key').read_text().strip(), SECRET)
                self.assertEqual((config.state / 'config' / 'setup-key').stat().st_mode & 0o777, 0o600)
                self.assertEqual((config.state / 'disk.img').read_bytes(), b'image')
                self.assertFalse(any((config.state / (name + '-nonce')).exists() for name in exposed))
                docker = next(args for args in fake.calls if args[:2] == ('docker', 'run')
                              and args[args.index('--name') + 1] == 'nbpayload-' + config.run_id)
                mounts = [docker[index + 1] for index, value in enumerate(docker[:-1])
                          if value == '--mount']
                self.assertEqual(mounts, [f'type=bind,src={docroot},dst=/payload,readonly'])
                self.assertEqual(docker[docker.index('--network') + 1], 'container:' + config.peer)
                self.assertNotIn(str(config.state / 'config'), repr(docker))
                self.assertNotIn(str(config.state / 'disk.img'), repr(docker))
                self.assertNotIn(SECRET, repr(fake.calls))
        self.assertFalse((config.state / 'payload').exists())
        self.assertFalse(config.state.exists())

    def test_partial_docker_run_and_qemu_launch_still_remove_owned_names(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        for needle in ('docker run', 'qemu-system-x86_64'):
            with self.subTest(needle=needle):
                fake = FakeCLI()
                def cli(argv, **kwargs):
                    result = fake(argv, **kwargs)
                    if needle in ' '.join(map(str, argv)):
                        raise HostGateError('command_failed')
                    return result
                with patch('host_runtime.run_checked', cli):
                    with self.assertRaises(HostGateError):
                        with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                            pass
                self.assertFalse(fake.present)
                self.assertFalse(config.state.exists())

    def test_partial_namespace_or_gateway_creation_is_reversed(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        for needle in ('netns add', 'link add gw-'):
            with self.subTest(needle=needle):
                fake = FakeCLI()
                def cli(argv, **kwargs):
                    result = fake(argv, **kwargs)
                    if needle in ' '.join(map(str, argv)):
                        raise HostGateError('command_failed')
                    return result
                with patch('host_runtime.run_checked', cli):
                    with self.assertRaises(HostGateError):
                        with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                            pass
                self.assertFalse(fake.present)

    def test_partial_nat_add_reverses_installed_rule(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        def cli(argv, **kwargs):
            result = fake(argv, **kwargs)
            if 'iptables -t nat -A' in ' '.join(map(str, argv)):
                raise HostGateError('command_failed')
            return result
        with patch('host_runtime.run_checked', cli):
            with self.assertRaises(HostGateError):
                with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                    pass
        self.assertFalse(fake.present)

    def test_missing_qemu_pidfile_fails_cleanup_closed(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(qemu_pid=False)
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(ResourceCleanupError):
                with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                    pass

    def test_qemu_pidfd_pinned_before_identity_then_signaled_and_polled(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        operations = []
        def cli(argv, **kwargs):
            value = fake(argv, **kwargs)
            if 'qemu-system-x86_64' in argv:
                (config.state / 'qemu.pid').write_text('424242')
            return value
        def openfd(pid, flags):
            operations.append(('open', pid))
            return 71
        def identity(pid, cfg):
            operations.append(('identity', pid))
            return True
        def send(fd, sig, _info):
            operations.append(('signal', fd, sig))
        with patch('host_runtime.run_checked', cli), patch('host_runtime.os.pidfd_open', side_effect=openfd), \
             patch('host_runtime._qemu_identity', side_effect=identity), \
             patch('host_runtime.signal.pidfd_send_signal', side_effect=send):
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                pass
        self.assertLess(operations.index(('open', 424242)), operations.index(('identity', 424242)))
        self.assertIn(('signal', 71, 15), operations)
        self.assertFalse(config.state.exists())

    def test_serial_collector_owned_and_stopped_before_vm_teardown(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI()
        class Collector:
            def __init__(self):
                self.stopped = False
            def terminate(self):
                self.stopped = True
            def wait(self, timeout):
                return 0
        collector = Collector()
        with patch('host_runtime.run_checked', fake), patch('host_runtime.subprocess.Popen', return_value=collector) as popen:
            with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2') as vm:
                vm.start_serial_collector(timeout=1200)
                self.assertEqual(popen.call_args.kwargs['env']['SERIAL_TIMEOUT'], '1200')
                self.assertNotIn(SECRET, repr(popen.call_args))
            self.assertTrue(collector.stopped)

    def test_cleanup_readback_fails_closed_on_owned_leak(self):
        config = RunConfig.from_env('x86_64', self.image, self.env)
        fake = FakeCLI(leak='namespace')
        with patch('host_runtime.run_checked', fake):
            with self.assertRaises(ResourceCleanupError):
                with GuestVM(config, setup_key=SECRET, management_url='http://10.0.0.2', peer_ip='100.64.0.2'):
                    pass


if __name__ == '__main__':
    unittest.main()
