"""Host phase gate tests using a live fake reference and authenticated identity shim."""
import json
import os
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).with_name('server-phase.sh')
CLIENT_PREFIX = ('E2E-BASELINE-VERSION: 0.82.0', 'UPGRADE-BASELINE-P2P-PASS',
                 'UPGRADE-BASELINE-READY', 'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS',
                 'UPGRADE-STATE-PASS', 'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS',
                 'UPGRADE-REBOOT-PASS', 'E2E-CLIENT-VERSION: 0.84.0',
                 'UPGRADE-RELAY-PASS', 'UPGRADE-CLIENT-PHASE-READY')


def phase(tmp_path, *, marker=True, transcript=None, changed=False, upgrade_ok=True,
          status_fault='', resume_failure=False, final_fault='', serial_pid='',
          stage_code='', stale_code='', real_upgrade=False, real_override_write=False,
          real_health=False):
    work = tmp_path / 'nbfixture-test'
    work.mkdir()
    (work / 'owner-marker').write_text(str(work))
    state = tmp_path / 'state'
    (state / 'config').mkdir(parents=True)
    lines = transcript if transcript is not None else (CLIENT_PREFIX if marker else ())
    if isinstance(lines, bytes):
        (state / 'console.log').write_bytes(lines)
    else:
        (state / 'console.log').write_text('\n'.join(lines) + '\n')
    (state / 'baseline-peer-id').write_text('guest-id')
    if stale_code:
        (state / 'server-transition-stage').write_text(stale_code + '\n')
    binpath = tmp_path / 'bin'
    binpath.mkdir()
    log = tmp_path / 'calls'
    for name, body in {
        'docker': '''echo "docker $*" >> "$CALLS"
if [ "$1" = exec ]; then
  if [ "$FINAL_STAGE" = 1 ]; then
    case "$FINAL_FAULT" in
      reference_status) exit 1;;
      reference_version) printf 'Daemon version: 0.81.0\\nNetBird IP: 100.1.2.3\\nManagement: Connected\\nSignal: Connected\\n'; exit 0;;
      reference_ip) printf 'Daemon version: 0.82.0\\nNetBird IP: 100.1.2.4\\nManagement: Connected\\nSignal: Connected\\n'; exit 0;;
    esac
  fi
  if [ "$STATUS_FAULT" = before ] || { [ "$STATUS_FAULT" = after ] && [ -f "$UPGRADE_CALLED" ]; }; then
    printf 'Daemon version: 0.81.0\\nNetBird IP: 100.1.2.4\\nManagement: Connected\\nSignal: Connected\\n'
  else
    printf 'Daemon version: 0.82.0\\nNetBird IP: 100.1.2.3\\nManagement: Connected\\nSignal: Connected\\n'
  fi
fi''',
        'python3': '''case "$*" in *guest-failure.py*) exec "$PYTHON_REAL" "$@";; esac
if [ "$1" = - ]; then exec "$PYTHON_REAL" "$@"; fi
echo "identity $*" >> "$CALLS"
case "$*" in
  *reference-peer-id*baseline) printf 'reference-id' > "$5";;
  *reference-peer-id*compare*) if [ "$CHANGED" = 1 ] || { [ "$FINAL_STAGE" = 1 ] && [ "$FINAL_FAULT" = reference_id ]; }; then exit 1; fi;;
  *baseline-peer-id*compare*) if [ "$FINAL_STAGE" = 1 ] && [ "$FINAL_FAULT" = guest_id ]; then exit 1; fi;;
esac''',
        'upgrade-server': '''echo "upgrade $*" >> "$CALLS"
touch "$UPGRADE_CALLED"
if [ "$UPGRADE_OK" != 1 ] && [ -n "$STAGE_CODE" ]; then printf '%b\\n' "$STAGE_CODE" > "$4"; fi
[ "$UPGRADE_OK" = 1 ]''',
    }.items():
        p = binpath / name
        p.write_text('#!/bin/sh\n' + body + '\n')
        p.chmod(0o755)
    (state / 'config' / 'management-url').write_text('http://127.0.0.1')
    if resume_failure:
        touch_stub = binpath / 'touch'
        touch_stub.write_text('#!/bin/sh\ncase "$1" in *continue-server-upgrade) exit 1;; esac\nexec /usr/bin/touch "$@"\n')
        touch_stub.chmod(0o755)
    phase_script = tmp_path / 'server-phase.sh'
    phase_script.write_text(SCRIPT.read_text())
    (tmp_path / 'guest-failure.py').write_text(SCRIPT.with_name('guest-failure.py').read_text())
    fixture_bin = tmp_path / 'fixtures' / 'upstream'
    fixture_bin.mkdir(parents=True)
    upgrade_stub = fixture_bin / 'upgrade-server.sh'
    upgrade_stub.write_text((binpath / 'upgrade-server').read_text())
    upgrade_stub.chmod(0o755)
    if real_upgrade:
        upgrade_stub.write_text((SCRIPT.parent / 'fixtures/upstream/upgrade-server.sh').read_text())
        (work / 'docker-compose.yml').write_text('services: {}\n')
        (work / 'compose.ci.yml').write_text('services: {}\n')
        (work / 'config.yaml').write_text('fixture')
        docker = binpath / 'docker'
        docker.write_text('#!' + sys.executable + '''
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if os.environ['REAL_HEALTH'] == '1' and args[0] != 'exec':
    work = Path(os.environ['SERVER_FIXTURE_WORKDIR'])
    after = (work/'up-called').exists()
    if 'config' in args:
        image = '0.84.0' if any('compose.upgrade.yml' in a for a in args) else '0.82.0'
        print(json.dumps({'services':{'netbird-server': {'image':'netbirdio/netbird-server:' + image, 'volumes':[{'type':'volume','target':'/var/lib/netbird'}, {'type':'bind','source':str(work/'config.yaml'),'target':'/etc/netbird/config.yaml'}]}}}))
    elif 'ps' in args: print('container-server')
    elif 'up' in args: (work/'up-called').touch()
    elif args[0] == 'inspect':
        if after:
            print('SYNTHETIC_DOCKER_SECRET', file=sys.stderr)
            sys.exit(1)
        print(json.dumps({'Config':{'Image':'netbirdio/netbird-server:0.82.0'}, 'State':{'Running':True}, 'Mounts':[{'Type':'volume','Name':'data','Destination':'/var/lib/netbird'}, {'Type':'bind','Source':str(work/'config.yaml'),'Destination':'/etc/netbird/config.yaml'}]}))
    else: sys.exit(1)
    sys.exit(0)
if args[0] == 'exec':
    print('Daemon version: 0.82.0\\nNetBird IP: 100.1.2.3\\nManagement: Connected\\nSignal: Connected')
elif 'config' in args:
    work = Path(os.environ['SERVER_FIXTURE_WORKDIR'])
    if any('compose.upgrade.yml' in a for a in args):
        print('SYNTHETIC_DOCKER_SECRET', file=sys.stderr)
        sys.exit(1)
    print(json.dumps({'services':{'netbird-server': {'image':'netbirdio/netbird-server:0.82.0'}}}))
elif 'ps' in args: print('container-server')
elif args[0] == 'inspect':
    if os.environ['REAL_OVERRIDE_WRITE'] == '1':
        (Path(os.environ['SERVER_FIXTURE_WORKDIR'])/'compose.upgrade.yml').mkdir()
        print('SYNTHETIC_DOCKER_SECRET', file=sys.stderr)
    print(json.dumps({'Config':{'Image':'netbirdio/netbird-server:0.82.0'},'State':{'Running':True}}))
else: sys.exit(1)
''')
        docker.chmod(0o755)
    env = dict(os.environ, PATH=f'{binpath}:{os.environ["PATH"]}', PYTHON_REAL=sys.executable, FINAL_STAGE='0', FINAL_FAULT=final_fault, CALLS=str(log), CHANGED=str(int(changed)), UPGRADE_OK=str(int(upgrade_ok)), STAGE_CODE=stage_code, REAL_OVERRIDE_WRITE=str(int(real_override_write)), REAL_HEALTH=str(int(real_health)), STATUS_FAULT=status_fault, UPGRADE_CALLED=str(tmp_path/'upgrade-called'), SERVER_PHASE_ATTEMPTS='1', SERVER_HEALTH_ATTEMPTS='1' if real_health else '60', SERVER_SERIAL_PID=serial_pid, E2E_RESULT_DIR=str(tmp_path/'result'), SERVER_FIXTURE_WORKDIR=str(work), SERVER_BASELINE_VERSION='0.82.0', SERVER_CANDIDATE_VERSION='0.84.0', PEER_CONTAINER='nbref-test', PEER_OVERLAY_IP='100.1.2.3', NB_MANAGEMENT_URL='http://127.0.0.1', FIXTURE_PAT=str(tmp_path/'pat'))
    result = subprocess.run(['bash', str(phase_script), str(state), '100.4.5.6'], env=env, capture_output=True, text=True, timeout=15)
    if final_fault:
        assert result.returncode == 0, result.stderr
        if final_fault == 'missing_checkpoint':
            (state / 'reference-after-version').unlink()
        if final_fault == 'missing_guest_checkpoint':
            (state / 'baseline-peer-id').unlink()
        result = subprocess.run(['bash', str(phase_script), '--verify-final', str(state), '100.4.5.6'],
                                env=dict(env, FINAL_STAGE='1'), capture_output=True, text=True, timeout=15)
    calls = log.read_text() if log.exists() else ''
    partial = tmp_path/'result'/'e2e-result.json'
    return result, calls, state, json.loads(partial.read_text()) if partial.exists() else None


def test_python_guest_failure_is_not_mislabeled_collector_exit_before_client_ready(tmp_path):
    for label, transcript in (
        ('baseline', b'UPGRADE-STAGE: baseline-package\nFAIL: package-invalid\n'),
        ('intermediate', b'UPGRADE-BASELINE-READY\nUPGRADE-IN-PLACE-PASS\nFAIL: state-invalid\n'),
    ):
        location = tmp_path / label
        location.mkdir()
        result, calls, state, partial = phase(location, transcript=transcript +
            b'setup-key=SyntheticNeverShow\n', serial_pid='999999999')
        assert result.returncode != 0
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'client_guest_failure'}
        assert 'upgrade ' not in calls
        assert 'SyntheticNeverShow' not in result.stdout + result.stderr
        assert not (state / 'config' / 'continue-server-upgrade').exists()


def test_client_marker_gates_server_migration_and_reference_continuity(tmp_path):
    result, calls, state, partial = phase(tmp_path)
    assert result.returncode == 0, result.stderr
    assert calls.count('docker exec') == 2
    assert calls.count('reference-peer-id') == 2
    assert calls.count('baseline-peer-id') == 2
    assert calls.index('reference-peer-id') < calls.index('upgrade ') < calls.rindex('reference-peer-id')
    assert (state/'config'/'continue-server-upgrade').exists()
    assert partial is None


def test_crlf_client_ready_record_releases_server_only_after_valid_prefix(tmp_path):
    # The hosted QEMU console uses CRLF for every complete marker record.
    transcript = ('\r\n'.join(CLIENT_PREFIX) + '\r\n').encode('ascii')
    result, calls, state, partial = phase(tmp_path, transcript=transcript)
    assert result.returncode == 0, result.stderr
    assert calls.index('reference-peer-id') < calls.index('upgrade ')
    assert (state / 'config' / 'continue-server-upgrade').exists()
    assert partial is None


def test_fake_or_unterminated_client_ready_record_never_migrates(tmp_path):
    prefix = ('\n'.join(CLIENT_PREFIX[:-1]) + '\n').encode('ascii')
    invalid = {
        'prefixed': b'noise UPGRADE-CLIENT-PHASE-READY\n',
        'embedded_cr': b'noise\rUPGRADE-CLIENT-PHASE-READY\n',
        'double_cr': b'UPGRADE-CLIENT-PHASE-READY\r\r\n',
        'unterminated': b'UPGRADE-CLIENT-PHASE-READY',
    }
    for name, suffix in invalid.items():
        location = tmp_path / name
        location.mkdir()
        result, calls, state, partial = phase(location, transcript=prefix + suffix,
                                              serial_pid=str(os.getpid()))
        assert result.returncode != 0, name
        assert 'upgrade ' not in calls, name
        assert not (state / 'config' / 'continue-server-upgrade').exists(), name
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'client_phase_timeout'}, name


def test_contaminated_earlier_client_prefix_record_never_migrates(tmp_path):
    # A valid ready record cannot compensate for a fake earlier proof record.
    invalid = {
        'prefixed_cr': b'garbage\rUPGRADE-BASELINE-P2P-PASS\r\n',
        'double_cr': b'UPGRADE-BASELINE-P2P-PASS\r\r\n',
        'embedded_vt': b'garbage\vUPGRADE-BASELINE-P2P-PASS\r\n',
        'embedded_ff': b'garbage\fUPGRADE-BASELINE-P2P-PASS\r\n',
        'nul': b'UPGRADE-BASELINE-P2P-\x00PASS\r\n',
        'partial': b'UPGRADE-BASELINE-P2P-PASS',
    }
    for name, corrupted in invalid.items():
        location = tmp_path / name
        location.mkdir()
        prefix = b'E2E-BASELINE-VERSION: 0.82.0\r\n'
        suffix = ('\r\n'.join(CLIENT_PREFIX[2:]) + '\r\n').encode('ascii')
        result, calls, state, partial = phase(location, transcript=prefix + corrupted + suffix)
        assert result.returncode != 0, name
        assert 'upgrade ' not in calls, name
        assert not (state / 'config' / 'continue-server-upgrade').exists(), name
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'client_phase_invalid'}, name
        assert 'garbage' not in result.stderr + result.stdout, name


def test_nul_in_ready_record_is_not_a_preliminary_checkpoint(tmp_path):
    prefix = ('\n'.join(CLIENT_PREFIX[:-1]) + '\n').encode('ascii')
    result, calls, state, partial = phase(tmp_path,
        transcript=prefix + b'UPGRADE-CLIENT-PHASE-\x00READY\n', serial_pid=str(os.getpid()))
    assert result.returncode != 0
    assert 'upgrade ' not in calls
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'client_phase_timeout'}


def test_missing_marker_never_migrates_or_resumes(tmp_path):
    # A live collector with no ready marker is an exhausted wait, not an exit.
    result, calls, state, partial = phase(tmp_path, marker=False, serial_pid=str(os.getpid()))
    assert result.returncode != 0 and 'upgrade ' not in calls
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'client_phase_timeout'}


def test_exited_serial_collector_is_guest_failure_not_timeout(tmp_path):
    # A recognized, complete guest FAIL marker is needed in addition to the exited PID.
    result, calls, state, partial = phase(tmp_path, serial_pid='99999999',
        transcript=('UPGRADE-BASELINE-READY', 'secret=SyntheticNeverShow',
                    'FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch\r'))
    assert result.returncode != 0 and 'upgrade ' not in calls
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'client_guest_failure'}
    assert result.stderr.strip() == 'server migration failed: client_guest_failure'


def test_exited_collector_without_fixed_guest_failure_is_unknown_not_guest_failure(tmp_path):
    # Socket close, collector deadline, and an unrecognized/partial FAIL line all leave no fixed marker.
    for name, transcript in {
        'socket_close': ('UPGRADE-BASELINE-READY', 'secret=SyntheticNeverShow'),
        'collector_deadline': ('UPGRADE-P2P-PASS', 'FAIL: arbitrary secret=SyntheticNeverShow'),
        'partial_marker': ('FAIL: P2P target-peer transport or upgrade-p2p-nonce',),
        'embedded_marker': ('secret=SyntheticNeverShow FAIL: candidate APK unavailable',),
        'embedded_cr': ('secret=SyntheticNeverShow\rFAIL: candidate APK unavailable',),
        'embedded_vt': ('secret=SyntheticNeverShow\vFAIL: candidate APK unavailable',),
        'embedded_ff': ('secret=SyntheticNeverShow\fFAIL: candidate APK unavailable',),
        'double_cr': ('FAIL: candidate APK unavailable\r\r',),
        'unterminated': b'FAIL: candidate APK unavailable',
    }.items():
        location = tmp_path / name
        location.mkdir()
        result, calls, state, partial = phase(location, serial_pid='99999999', transcript=transcript)
        assert result.returncode != 0 and 'upgrade ' not in calls, name
        assert not (state/'config'/'continue-server-upgrade').exists(), name
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'client_collector_exit'}, name
        assert result.stderr.strip() == 'server migration failed: client_collector_exit', name
        assert 'SyntheticNeverShow' not in result.stdout + result.stderr, name


def test_malformed_client_prefix_never_mutates_server(tmp_path):
    invalid = {
        'ready_only': ('UPGRADE-CLIENT-PHASE-READY',),
        'missing_relay': CLIENT_PREFIX[:10] + CLIENT_PREFIX[11:],
        'swapped_transport': CLIENT_PREFIX[:7] + (CLIENT_PREFIX[8], CLIENT_PREFIX[7]) + CLIENT_PREFIX[9:],
        'duplicate': CLIENT_PREFIX[:8] + (CLIENT_PREFIX[7],) + CLIENT_PREFIX[8:],
        'wrong_client_version': CLIENT_PREFIX[:9] + ('E2E-CLIENT-VERSION: 0.82.0',) + CLIENT_PREFIX[10:],
    }
    for name, transcript in invalid.items():
        location = tmp_path / name
        location.mkdir()
        result, calls, state, partial = phase(location, transcript=transcript)
        assert result.returncode != 0, name
        assert 'upgrade ' not in calls, name
        assert not (state / 'config' / 'continue-server-upgrade').exists(), name
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'client_phase_invalid'}, name
        assert 'secret=' not in result.stderr + result.stdout


def test_failed_server_migration_emits_sanitized_partial_without_resume(tmp_path):
    result, calls, state, partial = phase(tmp_path, upgrade_ok=False)
    assert result.returncode != 0 and 'upgrade ' in calls
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'server_transition_failed'}


def test_host_emits_only_valid_current_server_failure_stage(tmp_path):
    for name, code, stale, expected in (
        ('valid', 'recreate', '', 'recreate'),
        ('override_write', 'override_write', '', 'override_write'),
        ('health_inspect', 'verify_health_inspect_failed', '', 'verify_health_inspect_failed'),
        ('health_no_container', 'verify_health_no_container', '', 'verify_health_no_container'),
        ('health_image', 'verify_health_image_mismatch', '', 'verify_health_image_mismatch'),
        ('health_mount', 'verify_health_mounts_changed', '', 'verify_health_mounts_changed'),
        ('health_running', 'verify_health_not_running', '', 'verify_health_not_running'),
        ('health_unhealthy', 'verify_health_unhealthy', '', 'verify_health_unhealthy'),
        ('health_curl', 'verify_health_http_curl_failed', '', 'verify_health_http_curl_failed'),
        ('api_not_ready', 'verify_health_api_not_ready', '', 'verify_health_api_not_ready'),
        ('api_invalid', 'verify_health_api_invalid', '', 'verify_health_api_invalid'),
        ('old_503', 'verify_health_http_503', '', None),
        ('health_other', 'verify_health_http_status', '', 'verify_health_http_status'),
        ('health_old', 'verify_health_http_unhealthy', '', None),
        ('health_network', 'verify_health_network_invalid', '', 'verify_health_network_invalid'),
        ('health_json', 'verify_health_malformed_json', '', 'verify_health_malformed_json'),
        ('health_forged', 'verify_health_unhealthy\nSYNTHETIC_DOCKER_SECRET', '', None),
        ('health_crlf', 'verify_health_unhealthy\r', '', None),
        ('health_nul', 'verify_health_unhealthy\\000', '', None),
        ('health_long', 'verify_health_unhealthy' + 'x'*32, '', None),
        ('health_unknown', 'verify_health_unknown', '', None),
        ('override_write_forged', 'override_write\nSYNTHETIC_DOCKER_SECRET', '', None),
        ('missing', '', '', None),
        ('stale', '', 'verify_health', None),
        ('forged', 'recreate\nSYNTHETIC_DOCKER_SECRET', '', None),
        ('unknown', 'SYNTHETIC_DOCKER_SECRET', '', None),
    ):
        location = tmp_path / name
        location.mkdir()
        result, calls, state, partial = phase(location, upgrade_ok=False,
                                              stage_code=code, stale_code=stale)
        assert result.returncode != 0 and 'upgrade ' in calls, name
        assert not (state / 'config' / 'continue-server-upgrade').exists(), name
        assert result.stderr.strip() == 'server migration failed: server_transition_failed' + (
            f' (stage: {expected})' if expected else ''), name
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'server_transition_failed'}, name
        assert 'SYNTHETIC_DOCKER_SECRET' not in result.stderr + result.stdout, name


def test_host_success_discards_stale_diagnostic(tmp_path):
    result, _, state, partial = phase(tmp_path, stale_code='recreate')
    assert result.returncode == 0 and partial is None
    assert not (state / 'server-transition-stage').exists()


def test_real_upgrade_script_through_host_never_exposes_docker_secret(tmp_path):
    result, _, state, partial = phase(tmp_path, real_upgrade=True)
    assert result.returncode != 0
    assert result.stderr.strip() == 'server migration failed: server_transition_failed (stage: compose_after)'
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'server_transition_failed'}
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert 'SYNTHETIC_DOCKER_SECRET' not in result.stdout + result.stderr


def test_real_override_write_failure_through_host_is_fixed_and_secret_free(tmp_path):
    result, _, state, partial = phase(tmp_path, real_upgrade=True, real_override_write=True)
    assert result.returncode != 0
    assert result.stderr.strip() == 'server migration failed: server_transition_failed (stage: override_write)'
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'server_transition_failed'}
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert 'SYNTHETIC_DOCKER_SECRET' not in result.stdout + result.stderr


def test_real_health_inspect_failure_through_host_is_fixed_and_secret_free(tmp_path):
    result, _, state, partial = phase(tmp_path, real_upgrade=True, real_health=True)
    assert result.returncode != 0
    assert result.stderr.strip() == 'server migration failed: server_transition_failed (stage: verify_health_inspect_failed)'
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'server_transition_failed'}
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert 'SYNTHETIC_DOCKER_SECRET' not in result.stdout + result.stderr


def test_changed_reference_identity_fails_closed(tmp_path):
    result, _, state, partial = phase(tmp_path, changed=True)
    assert result.returncode != 0
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial is not None and partial['server_migration_reason'] == 'reference_after_changed'


def test_resume_marker_write_failure_emits_sanitized_partial_and_does_not_release_guest(tmp_path):
    result, calls, state, partial = phase(tmp_path, resume_failure=True)
    assert result.returncode != 0 and 'upgrade ' in calls
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'resume_signal_failed'}
    assert result.stderr.strip() == 'server migration failed: resume_signal_failed'


def test_post_migration_recheck_uses_safe_partial_result_for_every_failure(tmp_path):
    for fault, reason in (('guest_id', 'guest_identity_changed'),
                          ('missing_guest_checkpoint', 'guest_identity_changed'),
                          ('reference_status', 'reference_final_changed'),
                          ('reference_version', 'reference_final_changed'),
                          ('reference_ip', 'reference_final_changed'),
                          ('reference_id', 'reference_final_changed'),
                          ('missing_checkpoint', 'reference_final_changed')):
        location = tmp_path / fault
        location.mkdir()
        result, calls, state, partial = phase(location, final_fault=fault)
        assert result.returncode != 0, fault
        assert 'upgrade ' in calls, fault
        assert (state / 'config' / 'continue-server-upgrade').exists(), fault
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': reason}, fault
        assert result.stderr.strip() == f'server migration failed: {reason}', fault


def test_post_migration_recheck_passes_healthy_unchanged_peer(tmp_path):
    result, calls, _, partial = phase(tmp_path, final_fault='healthy')
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == '0.82.0'
    assert calls.count('docker exec') == 3
    assert partial is None


def test_wrong_reference_version_or_ip_before_or_after_fails(tmp_path):
    for position, reason in [('before', 'reference_before_invalid'), ('after', 'reference_after_changed')]:
        location = tmp_path / position
        location.mkdir()
        result, _, state, partial = phase(location, status_fault=position)
        assert result.returncode != 0
        assert not (state/'config'/'continue-server-upgrade').exists()
        assert partial is not None and partial['server_migration_reason'] == reason


def test_python_migration_rejects_bad_reference_before_compose(tmp_path):
    from unittest.mock import patch
    from host_runtime import HostGateError
    from host_scenario import SerialEvidence, migrate_server
    from test_host_scenario import PREFIX, config
    c = config(tmp_path)
    c.state.mkdir()
    (c.state / 'config').mkdir()
    (c.state / 'console.log').write_bytes(PREFIX)
    fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                    'peer_token': 'owned'})()
    wrong = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.84.0\n'
    with patch('host_scenario._server_image', return_value=('0.82.0', 'a'*64)), \
         patch('host_scenario._container_owned', return_value='b'*64), \
         patch('host_scenario.run_checked', return_value=wrong) as command:
        try:
            migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
        except HostGateError as error:
            assert error.reason == 'reference_before_invalid'
        else:
            assert False, 'wrong reference must fail'
        assert not any(call.args[0][0].endswith('upgrade-server.sh') for call in command.call_args_list)
    assert not (c.state / 'config/continue-server-upgrade').exists()
