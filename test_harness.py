#!/usr/bin/env python3
"""Active Python host compatibility and serial verdict contracts."""
import gzip
import shutil
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from host_runtime import HostGateError, RunMode
from host_scenario import SerialEvidence, _simple_final, await_client_prefix
from test_host_scenario import BASE, NEW, PREFIX, config

ROOT = Path(__file__).resolve().parent


def test_launcher_executes_python_cli_without_a_shell_harness():
    with tempfile.TemporaryDirectory():
        result = subprocess.run(['bash', str(ROOT / 'run-e2e.sh')], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 2
        assert 'usage: run_e2e.py ARCH IMAGE' in result.stderr
        assert 'harness.sh run' not in result.stderr


def test_legacy_payload_fixture_exposes_only_nonces_without_running_docker():
    # Execute the real fixture-writing block, stopping before namespace/network setup.
    source = (ROOT / 'harness.sh').read_text()
    start = source.index('    umask 077\n')
    end = source.index('    ip netns add "$ns"\n', start)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        state = root / 'state'
        image = root / 'image.gz'
        image.write_bytes(gzip.compress(b'image'))
        for module in ('guest_e2e.py', 'guest_checks.py', 'guest_proof.py', 'guest_status_json.py'):
            shutil.copyfile(ROOT / module, root / module)
        script = root / 'fixture.sh'
        script.write_text('''#!/usr/bin/env bash
set -euo pipefail
state="$STATE"
payload="nbpayload-fixture"
PEER_CONTAINER=nbref-fixture
PEER_PAYLOAD_PORT=18080
NB_SETUP_KEY=SYNTHETIC-PRIVATE-KEY
NB_MANAGEMENT_URL=http://fixture.example
PEER_OVERLAY_IP=100.64.0.2
p2p_nonce=nonce-p2p
relay_nonce=nonce-relay
upgrade_p2p_nonce=nonce-upgrade-p2p
upgrade_relay_nonce=nonce-upgrade-relay
server_p2p_nonce=nonce-server-p2p
server_relay_nonce=nonce-server-relay
warmup_nonce=nonce-warmup
docker() { printf '%s\\n' "$@" > "$DOCKER_ARGS"; }
''' + source[start:end])
        arguments = root / 'docker-args'
        result = subprocess.run(['bash', str(script)], cwd=root, capture_output=True,
                                text=True, timeout=10,
                                env={'PATH': '/usr/bin:/bin', 'HOME': str(root),
                                     'LANG': 'C', 'STATE': str(state),
                                     'IMAGE': str(image), 'DOCKER_ARGS': str(arguments)})
        assert result.returncode == 0, 'fixture block failed'
        assert 'SYNTHETIC-PRIVATE-KEY' not in result.stdout + result.stderr
        names = ('p2p', 'relay', 'upgrade-p2p', 'upgrade-relay',
                 'server-p2p', 'server-relay', 'warmup')
        docroot = state / 'payload'
        assert not docroot.is_symlink()
        assert docroot.stat().st_mode & 0o777 == 0o700
        assert {p.name for p in docroot.iterdir()} == {name + '-nonce' for name in names}
        for name in names:
            path = docroot / (name + '-nonce')
            assert path.is_file() and not path.is_symlink()
            assert path.stat().st_mode & 0o777 == 0o600
            assert (path.stat().st_uid, path.stat().st_gid) == (docroot.stat().st_uid, docroot.stat().st_gid)
            assert path.read_text().strip() == 'nonce-' + name
            assert not (state / (name + '-nonce')).exists()
            if name != 'warmup':
                assert (state / 'config' / (name + '-nonce')).read_text().strip() == 'nonce-' + name
        assert (state / 'config' / 'setup-key').read_text().strip() == 'SYNTHETIC-PRIVATE-KEY'
        assert (state / 'disk.img').read_bytes() == b'image'
        args = arguments.read_text().splitlines()
        assert args[args.index('--mount') + 1] == f'type=bind,src={docroot},dst=/payload,readonly'
        assert args[args.index('--network') + 1] == 'container:nbref-fixture'
        assert args[args.index('--directory') + 1] == '/payload'
        assert 'SYNTHETIC-PRIVATE-KEY' not in repr(args)


def test_legacy_payload_fixture_ignores_inherited_upgrade_and_credentials():
    # The real extracted fixture must run even when the parent requests another mode.
    for upgrade in ('VERSION_UPGRADE_APK', 'UPGRADE_APK'):
        inherited = {upgrade: '/nonexistent/ambient-upgrade.apk',
                     'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                     'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        with patch.dict('os.environ', inherited), patch(
                f'{__name__}.subprocess.run', wraps=subprocess.run) as run:
            test_legacy_payload_fixture_exposes_only_nonces_without_running_docker()
            assert run.call_count == 1
            child_env = run.call_args.kwargs['env']
            assert set(child_env) == {'PATH', 'HOME', 'LANG', 'STATE', 'IMAGE',
                                      'DOCKER_ARGS'}
            assert not set(inherited).intersection(child_env)


def test_strict_serial_gate_cannot_promote_a_bad_line_to_pass():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'console.log'
        path.write_bytes(PREFIX.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\v\n'))
        try:
            await_client_prefix(SerialEvidence(path), BASE, NEW, attempts=1, pause=lambda _: None)
        except HostGateError as error:
            assert error.reason == 'serial_invalid'
        else:
            assert False, 'embedded controls cannot count as proof'


def test_fresh_conffile_and_historical_have_distinct_mode_routes():
    from host_scenario import run_fresh, run_conffile_upgrade, run_version_upgrade
    with tempfile.TemporaryDirectory() as tmp:
        with patch('host_scenario._execute') as execute:
            for mode, route in ((RunMode.FRESH, run_fresh),
                                (RunMode.CONFFILE, run_conffile_upgrade),
                                (RunMode.VERSION, run_version_upgrade)):
                c = config(tmp, mode)
                route(c)
                assert execute.call_args.args[0] == c
        assert execute.call_count == 3


def test_fresh_and_conffile_require_measured_daemon_marker():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'console.log'
        for mode, prefix in ((RunMode.FRESH, b''),
                             (RunMode.CONFFILE, b'CONFFILE-UPGRADE-PASS\n')):
            path.write_bytes(prefix + b'P2P-OVERLAY-PASS\r\n'
                             b'E2E-GUEST-VERSION: 0.84.0\r\nRELAY-OVERLAY-PASS\r\n')
            assert _simple_final(SerialEvidence(path), NEW, mode, collector=lambda: None) == NEW
            path.write_bytes(path.read_bytes().replace(b'0.84.0', b'0.82.0'))
            try:
                _simple_final(SerialEvidence(path), NEW, mode, collector=lambda: None)
            except HostGateError as error:
                assert error.reason == 'final_phase_invalid'
            else:
                assert False, 'wrong measured daemon must fail'


if __name__ == '__main__':
    for test in (test_launcher_executes_python_cli_without_a_shell_harness,
                 test_legacy_payload_fixture_exposes_only_nonces_without_running_docker,
                 test_legacy_payload_fixture_ignores_inherited_upgrade_and_credentials,
                 test_strict_serial_gate_cannot_promote_a_bad_line_to_pass,
                 test_fresh_conffile_and_historical_have_distinct_mode_routes,
                 test_fresh_and_conffile_require_measured_daemon_marker):
        test()
    print('PASS: Python host NetBird harness contract')
