#!/usr/bin/env python3
"""Behavioral upgrade proof tests; all inputs are synthetic and non-secret."""
import importlib.util
import io
import json
import os
import shutil
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location('identity', ROOT / 'peer-identity.py')
identity = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(identity)


def status(target='P2P', other='Relayed', daemon='0.84.0', cli='0.84.0'):
    return (f'Peers detail:\n other.example.invalid:\n  NetBird IP: 100.99.1.4\n'
            f'  Status: Connected -- detail --\n  Connection type: {other}\n'
            f' reference.example.invalid:\n  NetBird IP: 100.99.1.3\n'
            f'  Status: Connected -- detail --\n  Connection type: {target}\n'
            f'OS: linux/amd64\nDaemon version: {daemon}\nCLI version: {cli}\n'
            'Management: Connected to http://192.0.2.1\nSignal: Connected to http://192.0.2.1\n')


def script(name, *args, input_text=None, env=None):
    return subprocess.run(['sh', str(ROOT / name), *args], input=input_text, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=15)


class StatusParserTests(unittest.TestCase):
    def test_only_target_peer_transport_counts(self):
        self.assertEqual(script('guest-status.sh', 'transport', '100.99.1.3', 'P2P',
                                input_text=status()).returncode, 0)
        self.assertNotEqual(script('guest-status.sh', 'transport', '100.99.1.3', 'Relayed',
                                   input_text=status()).returncode, 0)
        self.assertNotEqual(script('guest-status.sh', 'transport', '100.99.1.5', 'P2P',
                                   input_text=status()).returncode, 0)
        self.assertNotEqual(script('guest-status.sh', 'transport', '100.99.1.3', 'P2P',
                                   input_text=status().replace('Signal: Connected', 'Signal: Disconnected')).returncode, 0)
        duplicate = status().replace('OS: linux/amd64',
            ' duplicate.example.invalid:\n  NetBird IP: 100.99.1.3\n'
            '  Status: Connected -- detail --\n  Connection type: P2P\nOS: linux/amd64')
        self.assertNotEqual(script('guest-status.sh', 'transport', '100.99.1.3', 'P2P',
                                   input_text=duplicate).returncode, 0)

    def test_strict_version_parser_rejects_substrings_wildcards_duplicates(self):
        good = script('guest-status.sh', 'versions', input_text=status())
        self.assertEqual((good.returncode, good.stdout.strip()), (0, '0.84.0 0.84.0'))
        for bad in (status(daemon='0x84x0'), status(cli='release-0.84.0-test'),
                    status(daemon='0.84.0\nDaemon version: 0.82.0')):
            with self.subTest(bad=bad):
                self.assertNotEqual(script('guest-status.sh', 'versions', input_text=bad).returncode, 0)

    def test_fetch_requires_target_transport_on_both_sides_of_nonce(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'upgrade-p2p-nonce').write_text('fresh-test-payload\n')
            shutil.copyfile(ROOT / 'guest-status.sh', root / 'guest-status.sh')
            mock = root / 'bin'
            mock.mkdir()
            (mock / 'netbird').write_text('#!/bin/sh\ncat "$MOCK_STATUS"\n')
            (mock / 'wget').write_text(
                '#!/bin/sh\ncase "$*" in *"/warmup-nonce") exit 0 ;; esac\n'
                'touch "$WGET_MARKER"\nprintf "fresh-test-payload\\n"\n'
                'cp "$NEXT_STATUS" "$MOCK_STATUS"\n')
            for name in ('netbird', 'wget'):
                (mock / name).chmod(0o755)
            now, after = root / 'now', root / 'after'
            marker = root / 'wget-called'
            env = dict(os.environ, PATH=f'{mock}:{os.environ["PATH"]}',
                       E2E_CONFIG_DIR=str(root), MOCK_STATUS=str(now), NEXT_STATUS=str(after),
                       WGET_MARKER=str(marker), E2E_ATTEMPTS='1')
            def run(before_kind, after_kind, required='P2P'):
                now.write_text(status(target=before_kind))
                after.write_text(status(target=after_kind))
                marker.unlink(missing_ok=True)
                return script('guest-fetch.sh', '100.99.1.3', '18080', 'upgrade-p2p-nonce',
                              required, env=env)
            wrong_transport = run('Relayed', 'P2P')
            self.assertNotEqual(wrong_transport.returncode, 0)
            self.assertIn('E2E-FETCH-DIAG: required-transport-not-in-status', wrong_transport.stderr)
            self.assertFalse(marker.exists(), 'must not fetch before target is P2P')
            self.assertNotEqual(run('P2P', 'Relayed').returncode, 0)
            self.assertTrue(marker.exists(), 'must reject the delivered nonce after transport changes')
            self.assertEqual(run('P2P', 'P2P').returncode, 0)
            self.assertNotEqual(run('P2P', 'Relayed', 'Relayed').returncode, 0)
            self.assertFalse(marker.exists(), 'must not fetch before target is relayed')
            self.assertNotEqual(run('Relayed', 'P2P', 'Relayed').returncode, 0)
            self.assertTrue(marker.exists(), 'must reject relayed nonce after P2P transition')
            self.assertEqual(run('Relayed', 'Relayed', 'Relayed').returncode, 0)

    def test_idle_warmup_establishes_target_p2p_before_separate_proof(self):
        self._assert_idle_warmup('P2P', succeeds=True)

    def test_idle_warmup_establishes_target_relay_before_distinct_relay_proof(self):
        self._assert_idle_warmup('Relayed', succeeds=True, required='Relayed',
                                 proof_path='upgrade-relay-nonce', proof_value='relay-proof-value')

    def test_idle_warmup_wrong_transport_cannot_pass_relay_proof(self):
        self._assert_idle_warmup('P2P', succeeds=False, required='Relayed',
                                 proof_path='upgrade-relay-nonce', proof_value='relay-proof-value')

    def test_idle_warmup_on_wrong_transport_never_fetches_proof(self):
        self._assert_idle_warmup('Relayed', succeeds=False)

    def test_idle_warmup_cannot_substitute_for_mismatched_proof_nonce(self):
        self._assert_idle_warmup('P2P', succeeds=False, proof_value='wrong-proof')

    def _assert_idle_warmup(self, established, *, succeeds, proof_value='proof-value',
                            required='P2P', proof_path='upgrade-p2p-nonce'):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            expected = 'relay-proof-value' if proof_path == 'upgrade-relay-nonce' else 'proof-value'
            (root / proof_path).write_text(expected + '\n')
            shutil.copyfile(ROOT / 'guest-status.sh', root / 'guest-status.sh')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            (bin_dir / 'netbird').write_text('#!/bin/sh\ncat "$MOCK_STATUS"\n')
            (bin_dir / 'wget').write_text(
                '#!/bin/sh\n'
                'case "$*" in\n'
                '  *"/warmup-nonce") printf "%s\\n" proof-value; '
                'cp "$ESTABLISHED_STATUS" "$MOCK_STATUS"; '
                'printf "warmup\\n" >> "$FETCH_LOG" ;;\n'
                f'  *"/{proof_path}") printf "%s\\n" "$PROOF_VALUE"; '
                'printf "proof\\n" >> "$FETCH_LOG" ;;\n'
                '  *) exit 9 ;;\n'
                'esac\n')
            for name in ('netbird', 'wget'):
                (bin_dir / name).chmod(0o755)
            now, after, log = root / 'now', root / 'established', root / 'fetches'
            now.write_text(status(target='Idle'))
            after.write_text(status(target=established))
            env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}',
                       E2E_CONFIG_DIR=str(root), MOCK_STATUS=str(now),
                       ESTABLISHED_STATUS=str(after), FETCH_LOG=str(log),
                       PROOF_VALUE=proof_value, E2E_ATTEMPTS='1')
            result = script('guest-fetch.sh', '100.99.1.3', '18080', proof_path,
                            required, env=env)
            self.assertEqual(result.returncode == 0, succeeds, result.stderr)
            self.assertEqual(log.read_text().splitlines() if log.exists() else [],
                             ['warmup'] if established != required else ['warmup', 'proof'])
            if established != required:
                diagnostic = ('target-transport-parser-rejected' if required == 'Relayed'
                              else 'required-transport-not-in-status')
                self.assertIn(diagnostic, result.stderr)
            elif not succeeds:
                self.assertIn('payload-unavailable-or-transport-changed', result.stderr)


class FixtureIdentityTests(unittest.TestCase):
    def test_authenticated_peer_id_requires_one_matching_target(self):
        def read(peers):
            with patch.object(identity.urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps(peers).encode())) as opener:
                result = identity.peer_id('http://192.0.2.1', 'synthetic-token', '100.99.1.2')
                self.assertEqual(opener.call_args.args[0].get_header('Authorization'), 'Token synthetic-token')
                return result
        self.assertEqual(read([{'ip': '100.99.1.2/16', 'id': 'peer-a'},
                               {'ip': '100.99.1.4', 'id': 'peer-b'}]), 'peer-a')
        for peers in ([], [{'ip': '100.99.1.2', 'id': 'a'}, {'ip': '100.99.1.2', 'id': 'b'}],
                      [{'ip': None, 'id': 'a'}], [{'ip': '100.99.1.2', 'id': ''}]):
            with self.subTest(peers=peers):
                with patch.object(identity.urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps(peers).encode())):
                    with self.assertRaises(ValueError):
                        identity.peer_id('http://192.0.2.1', 'synthetic-token', '100.99.1.2')


class FixtureVersionTests(unittest.TestCase):
    def test_running_fixture_and_reference_use_selected_version_by_mode(self):
        # A candidate fixture in historical mode must fail this behavioral check.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            launcher = (ROOT / 'run-e2e.sh').read_text()
            # The disposable command stubs need no privileges; retain the production guard.
            launcher = launcher.replace('[[ ${EUID} -eq 0 ]]', '[[ 0 -eq 0 ]]')
            (root / 'run-e2e.sh').write_text(launcher)
            fixture = root / 'fixtures' / 'upstream'
            fixture.mkdir(parents=True)
            (fixture / 'start.sh').write_text(
                '#!/bin/sh\n'
                'printf "%s %s\\n" "$NETBIRD_FIXTURE_REF" "$NETBIRD_SERVER_VERSION" > "$CAPTURE/fixture"\n'
                'mkdir -p "$FIXTURE_ROOT/$FIXTURE_RUN_ID/state"\n'
                'printf "synthetic-only\\n" > "$FIXTURE_ROOT/$FIXTURE_RUN_ID/state/setup-key"\n'
                'touch "$FIXTURE_ROOT/$FIXTURE_RUN_ID/owner-marker"\n')
            (fixture / 'bootstrap.sh').write_text('#!/bin/sh\n: > "$1/pat"\n')
            (fixture / 'stop.sh').write_text('#!/bin/sh\nexit 0\n')
            (root / 'harness.sh').write_text(
                '#!/bin/sh\nprintf "%s\\n" "$REFERENCE_NETBIRD_VERSION" > "$CAPTURE/measured"\n')
            for path in [*fixture.glob('*.sh'), root / 'harness.sh']:
                path.chmod(0o755)
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            (bin_dir / 'docker').write_text(
                '#!/bin/sh\n'
                'if [ "$1" = run ]; then eval "image=\\${$#}"; printf "%s\\n" "$image" > "$CAPTURE/image"; fi\n'
                'if [ "$1" = logs ]; then printf "synthetic-secret-marker-do-not-emit\\n"; fi\n'
                'if [ "$1" = exec ] && [ "$3" = netbird ] && [ "$4" = status ]; then\n'
                ' if [ "${MOCK_DISCONNECTED:-}" = 1 ]; then\n'
                '  printf "Management: Disconnected\\nSignal: Disconnected\\n"\n'
                ' else\n'
                '  printf "Management: Connected\\nSignal: Connected\\nNetBird IP: 100.99.1.3\\nDaemon version: %s\\n" "$MOCK_DAEMON"\n'
                ' fi\n'
                'fi\n')
            (bin_dir / 'ip').write_text(
                '#!/bin/sh\nif [ "$1" = route ]; then echo "1.1.1.1 via 192.0.2.1 src 192.0.2.2"; else exit 1; fi\n')
            (bin_dir / 'sysctl').write_text('#!/bin/sh\necho 1\n')
            (bin_dir / 'uname').write_text('#!/bin/sh\necho x86_64\n')
            (bin_dir / 'sleep').write_text('#!/bin/sh\nexit 0\n')
            for path in bin_dir.iterdir():
                path.chmod(0o755)
            image = root / 'image.img'
            image.write_text('synthetic image')
            (root / 'provenance.json').write_text(json.dumps({
                'base_commit': 'b' * 40, 'base_package_version': '0.82.0',
                'base_package_release': '1', 'netbird_package_version': '0.84.0',
                'netbird_package_release': '1', 'upgrade_apk_sha256': 'c' * 64}))
            env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}',
                       RUNNER_TEMP=str(root), GITHUB_RUN_ID='123456', CAPTURE=str(root),
                       NETBIRD_TEST_VERSION='0.84.0')
            for mode in ('version', 'fresh', 'conffile', 'fresh-inherited', 'conffile-inherited'):
                with self.subTest(mode=mode):
                    run_env = dict(env, GITHUB_RUN_ID=mode, MOCK_DAEMON='0.82.0' if mode == 'version' else '0.84.0')
                    if mode.endswith('-inherited'):
                        run_env['base_version'] = '0.82.0'
                    run_env.pop('VERSION_UPGRADE_APK', None)
                    run_env.pop('CONFFILE_UPGRADE_APK', None)
                    if mode == 'version':
                        run_env['VERSION_UPGRADE_APK'] = str(root / 'candidate.apk')
                    elif mode.startswith('conffile'):
                        run_env['CONFFILE_UPGRADE_APK'] = str(root / 'candidate.apk')
                    result = subprocess.run(['bash', str(root / 'run-e2e.sh'), 'x86_64', str(image)],
                                            cwd=root, env=run_env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    expected = '0.82.0' if mode == 'version' else '0.84.0'
                    self.assertEqual((root / 'fixture').read_text(), f'v{expected} {expected}\n')
                    self.assertEqual((root / 'image').read_text(), f'netbirdio/netbird:{expected}\n')
                    self.assertEqual((root / 'measured').read_text(), expected + '\n')

            # A matching image tag is not proof of the daemon actually running in it.
            wrong = dict(env, GITHUB_RUN_ID='wrong', MOCK_DAEMON='0.84.0',
                         VERSION_UPGRADE_APK=str(root / 'candidate.apk'))
            result = subprocess.run(['bash', str(root / 'run-e2e.sh'), 'x86_64', str(image)],
                                    cwd=root, env=wrong, capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('reference peer version does not match fixture', result.stderr)

            disconnected = dict(env, GITHUB_RUN_ID='offline', MOCK_DAEMON='0.84.0', MOCK_DISCONNECTED='1')
            result = subprocess.run(['bash', str(root / 'run-e2e.sh'), 'x86_64', str(image)],
                                    cwd=root, env=disconnected, capture_output=True, text=True, timeout=15)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('reference peer failed to enroll', result.stderr)
            self.assertNotIn('synthetic-secret-marker-do-not-emit', result.stdout + result.stderr)

            # Never attest a numeric prefix of an ambiguous or malformed daemon line.
            docker = bin_dir / 'docker'
            original = docker.read_text()
            for index, measured in enumerate(('0.82.0-unknown', '0.82.0\nDaemon version: 0.84.0')):
                with self.subTest(measured=measured):
                    docker.write_text(original.replace('"$MOCK_DAEMON"', f'"{measured}"'))
                    (root / 'measured').unlink(missing_ok=True)
                    run_env = dict(env, GITHUB_RUN_ID=f'malformed{index}', MOCK_DAEMON='0.82.0',
                                   VERSION_UPGRADE_APK=str(root / 'candidate.apk'))
                    result = subprocess.run(['bash', str(root / 'run-e2e.sh'), 'x86_64', str(image)],
                                            cwd=root, env=run_env, capture_output=True, text=True, timeout=15)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse((root / 'measured').exists(), 'invalid daemon must not reach harness')
            docker.write_text(original)


class StateContinuityTests(unittest.TestCase):
    def test_profile_and_private_state_survive_legitimate_json_rewrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            (state / 'profiles.v1').mkdir()
            checkpoint = root / 'checkpoint'
            config = {'PrivateKey': 'syntheticPrivateKeyNotReal1234=',
                      'ManagementURL': {'Scheme': 'http', 'Host': '192.0.2.1'}}
            (state / 'default.json').write_text(json.dumps(config))
            mock = root / 'bin'
            mock.mkdir()
            (mock / 'jsonfilter').write_text(
                '#!/usr/bin/env python3\nimport json,sys\n'
                'p=json.load(open(sys.argv[sys.argv.index("-i")+1]))\n'
                'e=sys.argv[sys.argv.index("-e")+1]\n'
                'for k in e[2:].split(".") if e != "@" else []: p=p[k]\n'
                'print(p)\n')
            (mock / 'jsonfilter').chmod(0o755)
            env = dict(os.environ, PATH=f'{mock}:{os.environ["PATH"]}', E2E_STATE_DIR=str(state))
            def verify(phase):
                result = script('guest-state.sh', phase, str(checkpoint), env=env)
                self.assertNotIn(config['PrivateKey'], result.stdout + result.stderr)
                return result
            self.assertEqual(verify('snapshot').returncode, 0)
            config['ExtraMigrationField'] = True
            (state / 'default.json').write_text(json.dumps(config))
            self.assertEqual(verify('verify').returncode, 0)
            config['PrivateKey'] = 'anotherSyntheticKeyNotReal5678='
            (state / 'default.json').write_text(json.dumps(config))
            self.assertNotEqual(verify('verify').returncode, 0)
            config['PrivateKey'] = 'syntheticPrivateKeyNotReal1234='
            (state / 'default.json').write_text(json.dumps(config))
            (state / 'profiles.v1' / 'broken.json').write_text('{not valid')
            self.assertNotEqual(verify('verify').returncode, 0)


    def test_baseline_without_profiles_migrates_and_keeps_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            (state / 'default.json').write_text(json.dumps({
                'PrivateKey': 'syntheticPrivateKeyNotReal1234=',
                'ManagementURL': {'Scheme': 'http', 'Host': '192.0.2.1'}}))
            mock = root / 'bin'
            mock.mkdir()
            (mock / 'jsonfilter').write_text(
                '#!/usr/bin/env python3\nimport json,sys\n'
                'p=json.load(open(sys.argv[sys.argv.index("-i")+1]))\n'
                'e=sys.argv[sys.argv.index("-e")+1]\n'
                'for k in e[2:].split(".") if e != "@" else []: p=p[k]\n'
                'print(p)\n')
            (mock / 'jsonfilter').chmod(0o755)
            env = dict(os.environ, PATH=f'{mock}:{os.environ["PATH"]}', E2E_STATE_DIR=str(state))
            checkpoint = root / 'checkpoint'
            self.assertEqual(script('guest-state.sh', 'snapshot', str(checkpoint), env=env).returncode, 0)
            self.assertEqual(script('guest-state.sh', 'verify', str(checkpoint), env=env).returncode, 0)
            self.assertNotEqual(script('guest-state.sh', 'verify-migrated', str(checkpoint), env=env).returncode, 0)
            (state / 'profiles.v1').mkdir()
            self.assertEqual(script('guest-state.sh', 'verify-migrated', str(checkpoint), env=env).returncode, 0)
            (state / 'profiles.v1').rename(state / 'profiles.v1.old')
            (state / 'profiles.v1').mkdir()
            self.assertNotEqual(script('guest-state.sh', 'verify-migrated', str(checkpoint), env=env).returncode, 0)


class ApkDiagnosticsTests(unittest.TestCase):
    def test_bounded_error_excerpt_retains_dependency_cause_but_not_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'apk.log'
            path.write_text('download progress\nERROR: unable to select packages:\n'
                            '  netbird: missing dependency libexample\n'
                            'ERROR: Token nbp_SyntheticDoNotShow\n' +
                            ('ERROR: repeated failure\n' * 40))
            result = script('guest-apk-error.sh', str(path))
            self.assertEqual(result.returncode, 0)
            self.assertIn('unable to select packages', result.stdout)
            self.assertNotIn('nbp_SyntheticDoNotShow', result.stdout + result.stderr)
            self.assertLessEqual(len(result.stdout.splitlines()), 8)
            self.assertTrue(all(len(line) <= 160 for line in result.stdout.splitlines()))


class VersionReadinessTests(unittest.TestCase):
    def test_waits_for_exact_daemon_and_cli_transition(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'guest-status.sh').write_bytes((ROOT / 'guest-status.sh').read_bytes())
            mock = root / 'bin'
            mock.mkdir()
            counter = root / 'calls'
            (mock / 'netbird').write_text(
                '#!/bin/sh\n'
                'n=$(cat "$MOCK_COUNTER" 2>/dev/null || echo 0)\n'
                'n=$((n+1)); echo "$n" > "$MOCK_COUNTER"\n'
                'if [ "$n" -lt 2 ]; then printf "Daemon version: 0.82.0\\nCLI version: 0.84.0\\n"; '
                'else printf "Daemon version: 0.84.0\\nCLI version: 0.84.0\\n"; fi\n')
            (mock / 'netbird').chmod(0o755)
            env = dict(os.environ, PATH=f'{mock}:{os.environ["PATH"]}',
                       E2E_CONFIG_DIR=str(root), MOCK_COUNTER=str(counter), E2E_VERSION_ATTEMPTS='2')
            self.assertEqual(script('guest-wait-version.sh', '0.84.0', env=env).returncode, 0)
            self.assertEqual(counter.read_text().strip(), '2')
            counter.unlink()
            self.assertNotEqual(script('guest-wait-version.sh', '0.85.0', env=env).returncode, 0)


class PackageInventoryTests(unittest.TestCase):
    def test_installed_apk_db_matches_exact_baseline_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / 'installed'
            db.write_text('P:netbird\nV:0.82.0-r1\nA:x86_64\n\nP:other\nV:1-r1\n')
            env = dict(os.environ, E2E_APK_DB=str(db))
            self.assertEqual(script('guest-package.sh', '0.82.0', '1', env=env).returncode, 0)
            self.assertNotEqual(script('guest-package.sh', '0.84.0', '1', env=env).returncode, 0)
            db.write_text('P:netbird\nV:0.82.0-r1\n\nP:netbird\nV:0.82.0-r1\n')
            self.assertNotEqual(script('guest-package.sh', '0.82.0', '1', env=env).returncode, 0)


class GuestFailureDiagnosticsTests(unittest.TestCase):
    def test_python_guest_fixed_reasons_are_classified_and_sanitized_at_every_phase(self):
        reasons = ('package-invalid', 'state-invalid', 'status-versions-invalid',
                   'status-transport-invalid', 'payload-invalid', 'guest-operation-invalid',
                   'guest-python-import-invalid')
        prefixes = (b'UPGRADE-STAGE: baseline-package\n',
                    b'UPGRADE-BASELINE-READY\nUPGRADE-IN-PLACE-PASS\n',
                    b'UPGRADE-CLIENT-PHASE-READY\nUPGRADE-SERVER-P2P-PASS\n')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            for prefix in prefixes:
                for reason in reasons:
                    with self.subTest(prefix=prefix, reason=reason):
                        log.write_bytes(b'setup-key=SyntheticNeverShow\n' + prefix +
                                        b'FAIL: ' + reason.encode('ascii') + b'\r\n' +
                                        b'FAIL: arbitrary secret=SyntheticNeverShow\n')
                        classified = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                                     '--has-failure', str(log)], capture_output=True, text=True)
                        self.assertEqual(classified.returncode, 0, reason)
                        self.assertEqual(classified.stdout + classified.stderr, '')
                        filtered = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                                   str(log)], capture_output=True, text=True)
                        self.assertEqual(filtered.returncode, 0)
                        self.assertIn('FAIL: ' + reason, filtered.stdout)
                        self.assertNotIn('SyntheticNeverShow', filtered.stdout + filtered.stderr)

    def test_guest_failure_classifier_requires_lf_terminated_exact_record(self):
        marker = b'FAIL: candidate APK unavailable'
        cases = (
            (b'secret=SyntheticNeverShow\n' + marker + b'\n', True),
            (b'secret=SyntheticNeverShow\r\n' + marker + b'\r\n', True),
            (b'secret=SyntheticNeverShow\r' + marker + b'\n', False),
            (b'secret=SyntheticNeverShow\v' + marker + b'\n', False),
            (b'secret=SyntheticNeverShow\f' + marker + b'\n', False),
            (marker + b'\r\r\n', False),
            (marker + b'\r', False),
            (marker, False),
        )
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            for content, expected in cases:
                with self.subTest(content=content):
                    log.write_bytes(content)
                    result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                             '--has-failure', str(log)],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, expected)
                    self.assertEqual(result.stdout + result.stderr, '')

    def test_unknown_phase_fallback_is_neutral_and_secret_free(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            log.write_text('secret=SyntheticNeverShow\nFAIL: arbitrary secret=SyntheticNeverShow\n')
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), 'guest failed without a recognized safe marker')
            self.assertNotIn('SyntheticNeverShow', result.stdout + result.stderr)

    def test_intermediate_client_checkpoints_are_reported_without_untrusted_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            log.write_text('secret=never-show\nUPGRADE-BASELINE-READY\n'
                           'UPGRADE-IP-PASS\nUPGRADE-STATE-PASS\nUPGRADE-P2P-PASS\n'
                           'UPGRADE-REBOOT-PASS\nUPGRADE-RELAY-PASS\n'
                           'FAIL: arbitrary secret=never-show\n')
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            for marker in ('UPGRADE-BASELINE-READY', 'UPGRADE-IP-PASS',
                           'UPGRADE-STATE-PASS', 'UPGRADE-P2P-PASS',
                           'UPGRADE-REBOOT-PASS', 'UPGRADE-RELAY-PASS'):
                self.assertIn(marker, result.stdout)
            self.assertNotIn('never-show', result.stdout + result.stderr)

    def test_host_server_failure_surfaces_only_filtered_console_before_cleanup(self):
        # Execute the real harness failure branch without privileged QEMU/network setup.
        harness = (ROOT / 'harness.sh').read_text()
        branch = harness.split('        if ! SERVER_SERIAL_PID="$serial_pid" bash "$root/server-phase.sh"', 1)[1]
        branch = '        if ! SERVER_SERIAL_PID="$serial_pid" bash "$root/server-phase.sh"' + branch.split('        wait "$serial_pid" || serial_rc=$?', 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = root / 'state'
            state.mkdir()
            (state / 'console.log').write_text('UPGRADE-BASELINE-READY\r\n'
                'secret=never-show\r\nUPGRADE-P2P-PASS\r\n'
                'E2E-FETCH-DIAG: required-transport-not-in-status\r\n'
                'FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch\r\n'
                'FAIL: arbitrary secret=never-show\r\n')
            (root / 'guest-failure.py').write_text((ROOT / 'guest-failure.py').read_text())
            server = root / 'server-phase.sh'
            server.write_text('#!/bin/sh\necho "server migration failed: client_guest_failure" >&2\nexit 1\n')
            shell = ('set -euo pipefail\nstate="$1"\nroot="$2"\nbaseline_ip=100.4.5.6\n'
                     'sleep 30 & serial_pid=$!\ntrap "kill $serial_pid 2>/dev/null || true" EXIT\n'
                     + branch + '\n')
            result = subprocess.run(['bash', '-c', shell, 'test', str(state), str(root)],
                                    capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('UPGRADE-P2P-PASS', result.stderr)
            self.assertIn('E2E-FETCH-DIAG: required-transport-not-in-status', result.stderr)
            self.assertIn('FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch', result.stderr)
            self.assertNotIn('never-show', result.stdout + result.stderr)

    def test_baseline_failure_excerpt_omits_untrusted_console_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            log.write_text('guest boot\r\nsetup-key=SyntheticNeverShow\r\n'
                           'UPGRADE-STAGE: baseline-package\r\n'
                           'OpenWrt console: FAIL: baseline APK not installed\r\n'
                           'FAIL: Token SyntheticNeverShow\r\n')
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('FAIL: baseline APK not installed', result.stdout)
            self.assertIn('UPGRADE-STAGE: baseline-package', result.stdout)
            self.assertNotIn('SyntheticNeverShow', result.stdout + result.stderr)


    def test_post_upgrade_failure_reports_only_fixed_reason_and_numeric_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            log.write_text('secret=never-show\nUPGRADE-KEYLESS-PASS\n'
                           'E2E-CANDIDATE-ACTUAL: 0.82.0 0.84.0\n'
                           'E2E-FETCH-DIAG: required-transport-not-in-status\n'
                           'FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch\n')
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('E2E-CANDIDATE-ACTUAL: 0.82.0 0.84.0', result.stdout)
            self.assertIn('E2E-FETCH-DIAG: required-transport-not-in-status', result.stdout)
            self.assertIn('FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch', result.stdout)
            self.assertNotIn('never-show', result.stdout + result.stderr)


    def test_server_wait_and_final_transport_failure_are_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            log.write_text('secret=never-show\nUPGRADE-CLIENT-PHASE-READY\n'
                           'FAIL: host server migration checkpoint timed out\n'
                           'FAIL: final P2P payload or transport invalid\n')
            result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0)
            self.assertIn('UPGRADE-CLIENT-PHASE-READY', result.stdout)
            self.assertIn('FAIL: host server migration checkpoint timed out', result.stdout)
            self.assertIn('FAIL: final P2P payload or transport invalid', result.stdout)
            self.assertNotIn('never-show', result.stdout + result.stderr)


    def test_known_guest_failures_are_reported_without_console_secrets(self):
        reasons = ('NetBird IP changed', 'candidate APK unavailable',
                   'insufficient guest disk space before APK upgrade',
                   'candidate APK not installed', 'reboot checkpoint missing',
                   'forced-relay daemon failed to start')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            for reason in reasons:
                with self.subTest(reason=reason):
                    log.write_text('secret=never-show\nFAIL: ' + reason + '\n'
                                   'FAIL: arbitrary secret=never-show\n')
                    result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0)
                    self.assertIn('FAIL: ' + reason, result.stdout)
                    self.assertNotIn('never-show', result.stdout + result.stderr)

class PhaseMarkerOrderTests(unittest.TestCase):
    def test_intermediate_version_failure_diagnostics_are_allowlisted(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            for reason in ('intermediate live daemon status unavailable',
                           'intermediate live daemon version unavailable',
                           'intermediate live daemon version mismatch'):
                log.write_text('secret=never-show\nFAIL: ' + reason + '\n')
                result = subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'), str(log)],
                                        capture_output=True, text=True)
                self.assertIn('FAIL: ' + reason, result.stdout)
                self.assertNotIn('never-show', result.stdout + result.stderr)

    def test_requires_exact_single_ordered_phase_markers(self):
        markers = ('E2E-BASELINE-VERSION: 0.82.0', 'UPGRADE-BASELINE-P2P-PASS', 'UPGRADE-BASELINE-READY',
                   'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS', 'UPGRADE-STATE-PASS',
                   'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS', 'UPGRADE-REBOOT-PASS',
                   'E2E-CLIENT-VERSION: 0.84.0', 'UPGRADE-RELAY-PASS', 'UPGRADE-CLIENT-PHASE-READY',
                   'UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
                   'E2E-GUEST-VERSION: 0.84.0', 'VERSION-UPGRADE-PASS')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            def check(lines):
                log.write_text('secret=never-show\n' + '\n'.join(lines) + '\n')
                return subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                       '--verify-phases', str(log)], capture_output=True, text=True)
            self.assertEqual(check(markers).returncode, 0)
            for invalid in (markers[1:], markers[:9] + markers[10:],
                            markers[:9] + (markers[10], markers[9]) + markers[11:],
                            markers[:9] + (markers[9],) + markers[9:]):
                result = check(invalid)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('never-show', result.stdout + result.stderr)


class ClientPrefixGateTests(unittest.TestCase):
    def test_server_transition_prefix_requires_order_unique_versions_and_transport(self):
        markers = ('E2E-BASELINE-VERSION: 0.82.0', 'UPGRADE-BASELINE-P2P-PASS',
                   'UPGRADE-BASELINE-READY', 'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS',
                   'UPGRADE-STATE-PASS', 'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS',
                   'UPGRADE-REBOOT-PASS', 'E2E-CLIENT-VERSION: 0.84.0',
                   'UPGRADE-RELAY-PASS', 'UPGRADE-CLIENT-PHASE-READY')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            def check(lines):
                log.write_text('secret=never-show\n' + '\n'.join(lines) + '\n')
                return subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                       '--verify-client-prefix', str(log), '0.82.0', '0.84.0'],
                                      capture_output=True, text=True)
            self.assertEqual(check(markers).returncode, 0)
            invalid = (markers[1:], markers[:7] + markers[8:],
                       markers[:8] + (markers[8],) + markers[8:],
                       markers[:7] + (markers[8], markers[7]) + markers[9:],
                       markers[:9] + ('E2E-CLIENT-VERSION: 0.82.0',) + markers[10:],
                       ('E2E-BASELINE-VERSION: 0.84.0',) + markers[1:],
                       markers[:9] + ('UPGRADE-SERVER-P2P-PASS',) + markers[9:])
            for transcript in invalid:
                with self.subTest(transcript=transcript):
                    result = check(transcript)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn('never-show', result.stdout + result.stderr)


class IntermediateMarkerOrderTests(unittest.TestCase):
    def test_ip_state_keyless_are_unique_and_in_guest_order(self):
        markers = ('E2E-BASELINE-VERSION: 0.82.0', 'UPGRADE-BASELINE-P2P-PASS', 'UPGRADE-BASELINE-READY',
                   'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS', 'UPGRADE-STATE-PASS',
                   'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS', 'UPGRADE-REBOOT-PASS',
                   'E2E-CLIENT-VERSION: 0.84.0', 'UPGRADE-RELAY-PASS', 'UPGRADE-CLIENT-PHASE-READY',
                   'UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
                   'E2E-GUEST-VERSION: 0.84.0', 'VERSION-UPGRADE-PASS')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / 'console.log'
            def check(lines):
                log.write_text('secret=never-show\n' + '\n'.join(lines) + '\n')
                return subprocess.run([sys.executable, str(ROOT / 'guest-failure.py'),
                                       '--verify-phases', str(log)], capture_output=True, text=True)
            self.assertEqual(check(markers).returncode, 0)
            for index in (3, 4, 5):
                with self.subTest(marker=markers[index]):
                    for invalid in (markers[:index] + markers[index + 1:],
                                    markers[:index] + (markers[index],) + markers[index:],
                                    markers[:index] + (markers[index + 1], markers[index]) + markers[index + 2:]):
                        result = check(invalid)
                        self.assertNotEqual(result.returncode, 0, invalid)
                        self.assertNotIn('never-show', result.stdout + result.stderr)


class GuestFinalPhaseTests(unittest.TestCase):
    def test_server_resume_controls_fresh_p2p_and_relay_proofs(self):
        # Removing the resume wait, reusing a nonce, or fetching on the wrong
        # transport must change the observable transcript or exit status.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fw = root / 'config'
            fw.mkdir()
            state = root / 'netbird'
            state.mkdir()
            checkpoint = root / 'checkpoint'
            checkpoint.write_text('100.99.1.2\n')
            (root / 'rebooted').touch()
            for name, value in {'management-url': 'http://192.0.2.1',
                                'peer-ip': '100.99.1.3', 'payload-port': '18080',
                                'baseline-version': '0.82.0', 'candidate-version': '0.84.0',
                                'candidate-release': '1'}.items():
                (fw / name).write_text(value + '\n')
            (fw / 'guest-package.sh').write_text('#!/bin/sh\nexit 0\n')
            (fw / 'guest-state.sh').write_text('#!/bin/sh\nexit 0\n')
            (fw / 'guest-wait-version.sh').write_text('#!/bin/sh\nexit 0\n')
            (fw / 'guest-status.sh').write_text(
                '#!/bin/sh\ncase "$1" in versions) echo "0.84.0 0.84.0";; '
                'daemon) echo 0.84.0;; esac\n')
            (fw / 'guest-fetch.sh').write_text(
                '#!/bin/sh\nprintf "%s %s\\n" "$3" "$4" >> "$PROOF_LOG"\n'
                'if [ "$3" = server-p2p-nonce ] && [ "${FINAL_WRONG:-0}" = 1 ]; then '
                'printf "Relayed\\n" > "$TRANSPORT"; fi\n'
                '[ "$(cat "$TRANSPORT")" = "$4" ] || exit 1\n'
                '[ -s "$E2E_CONFIG_DIR/$3" ] || exit 1\n'
                'if [ "$3" = upgrade-relay-nonce ] && [ "${SIGNAL_RESUME:-0}" = 1 ]; then '
                'touch "$E2E_CONFIG_DIR/continue-server-upgrade"; fi\n')
            for nonce in ('upgrade-relay-nonce', 'server-p2p-nonce', 'server-relay-nonce'):
                (fw / nonce).write_text(nonce + '-unique\n')
            bin_dir = root / 'bin'
            bin_dir.mkdir()
            (bin_dir / 'netbird').write_text(
                '#!/bin/sh\ncase "$1 $2" in "status -d") '
                'printf "Daemon version: 0.84.0\\nCLI version: 0.84.0\\n";; '
                '"status --check") [ "$(cat "$TRANSPORT")" = Relayed ];; '
                '"status ") echo "NetBird IP: 100.99.1.2";; esac\n')
            (bin_dir / 'timeout').write_text('#!/bin/sh\nshift; "$@"\n')
            (bin_dir / 'sleep').write_text('#!/bin/sh\n/bin/sleep 0.01\n')
            (bin_dir / 'service-run').write_text(
                '#!/bin/sh\nprintf "Relayed\\n" > "$TRANSPORT"\n')
            (bin_dir / 'init').write_text(
                '#!/bin/sh\ncase "$1" in start|restart) '
                'printf "P2P\\n" > "$TRANSPORT";; esac\n')
            for path in bin_dir.iterdir():
                path.chmod(0o755)
            guest = (ROOT / 'guest-version-upgrade.sh').read_text()
            guest = guest.replace('/mnt/e2e', str(fw)).replace('/root/.config/netbird', str(state))
            guest = guest.replace('/root/e2e-version-upgrade-checkpoint', str(checkpoint))
            guest = guest.replace('/root/e2e-upgrade-rebooting', str(root / 'rebooted'))
            guest = guest.replace('/etc/init.d/netbird', str(bin_dir / 'init'))
            guest = guest.replace('/usr/bin/netbird service run', str(bin_dir / 'service-run'))
            guest = guest.replace('/var/run/netbird.sock', str(root / 'socket'))
            guest = guest.replace('/tmp/netbird-relay.log', str(root / 'relay.log'))
            guest_path = root / 'guest.sh'
            guest_path.write_text(guest)
            proof = root / 'proof'
            transport = root / 'transport'
            env = dict(os.environ, PATH=f'{bin_dir}:{os.environ["PATH"]}',
                       E2E_CONFIG_DIR=str(fw), PROOF_LOG=str(proof), TRANSPORT=str(transport))
            def run(resume, wrong=False):
                proof.unlink(missing_ok=True)
                (fw / 'continue-server-upgrade').unlink(missing_ok=True)
                transport.write_text('P2P\n')
                return script(str(guest_path), env=dict(env, SIGNAL_RESUME=str(int(resume)),
                                                        FINAL_WRONG=str(int(wrong))))
            blocked = run(False)
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn('UPGRADE-CLIENT-PHASE-READY', blocked.stdout, blocked.stderr)
            self.assertNotIn('VERSION-UPGRADE-PASS', blocked.stdout)
            self.assertNotIn('UPGRADE-SERVER-P2P-PASS', blocked.stdout)
            self.assertEqual(proof.read_text(), 'upgrade-relay-nonce Relayed\n')
            wrong = run(True, wrong=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertNotIn('UPGRADE-SERVER-P2P-PASS', wrong.stdout)
            self.assertNotIn('VERSION-UPGRADE-PASS', wrong.stdout)
            resumed = run(True)
            self.assertEqual(resumed.returncode, 0, resumed.stderr)
            self.assertEqual(proof.read_text(), 'upgrade-relay-nonce Relayed\n'
                             'server-p2p-nonce P2P\nserver-relay-nonce Relayed\n')
            lines = resumed.stdout.splitlines()
            for before, after in zip(('UPGRADE-CLIENT-PHASE-READY',
                                       'UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
                                       'E2E-GUEST-VERSION: 0.84.0'),
                                      ('UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
                                       'E2E-GUEST-VERSION: 0.84.0', 'VERSION-UPGRADE-PASS')):
                self.assertLess(lines.index(before), lines.index(after))


class GuestWiringTests(unittest.TestCase):
    def test_upgrade_console_failure_uses_safe_filter(self):
        harness = (ROOT / 'harness.sh').read_text()
        failed = harness.split('if (( serial_rc != 0 ))', 1)[1].split("grep -F 'Connection type: P2P'", 1)[0]
        self.assertIn('python3 "$root/guest-failure.py" "$state/console.normalized"', failed)

    def test_baseline_p2p_is_proved_before_in_place_upgrade(self):
        guest = (ROOT / 'guest-version-upgrade.sh').read_text()
        baseline_fetch = 'sh "$fw/guest-fetch.sh" "$peer_ip" "$port" p2p-nonce P2P'
        self.assertIn(baseline_fetch, guest)
        self.assertLess(guest.index(baseline_fetch), guest.index('echo UPGRADE-BASELINE-READY'))
        self.assertLess(guest.index('echo UPGRADE-BASELINE-READY'), guest.index('echo UPGRADE-IN-PLACE-PASS'))

    def test_upgrade_uses_measured_final_version_and_ordered_target_checks(self):
        guest = (ROOT / 'guest-version-upgrade.sh').read_text()
        self.assertIn('guest-fetch.sh', guest)
        self.assertIn('guest-state.sh', guest)
        self.assertIn('guest-apk-error.sh', guest)
        self.assertIn('guest-status.sh" daemon', guest)
        self.assertNotIn('echo \'E2E-GUEST-VERSION: \'"$candidate"', guest)


if __name__ == '__main__':
    unittest.main()
