"""Host phase gate tests using a live fake reference and authenticated identity shim."""
import json
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).with_name('server-phase.sh')


def phase(tmp_path, *, marker=True, changed=False, upgrade_ok=True, status_fault='', resume_failure=False):
    work = tmp_path / 'nbfixture-test'
    work.mkdir()
    (work / 'owner-marker').write_text(str(work))
    state = tmp_path / 'state'
    (state / 'config').mkdir(parents=True)
    (state / 'console.log').write_text('UPGRADE-CLIENT-PHASE-READY\n' if marker else '')
    (state / 'baseline-peer-id').write_text('guest-id')
    binpath = tmp_path / 'bin'
    binpath.mkdir()
    log = tmp_path / 'calls'
    for name, body in {
        'docker': '''echo "docker $*" >> "$CALLS"
if [ "$1" = exec ]; then
  if [ "$STATUS_FAULT" = before ] || { [ "$STATUS_FAULT" = after ] && [ -f "$UPGRADE_CALLED" ]; }; then
    printf 'Daemon version: 0.81.0\\nNetBird IP: 100.1.2.4\\nManagement: Connected\\nSignal: Connected\\n'
  else
    printf 'Daemon version: 0.82.0\\nNetBird IP: 100.1.2.3\\nManagement: Connected\\nSignal: Connected\\n'
  fi
fi''',
        'python3': '''echo "identity $*" >> "$CALLS"
case "$*" in *reference-peer-id*compare*) if [ "$CHANGED" = 1 ]; then exit 1; fi;; esac''',
        'upgrade-server': '''echo "upgrade $*" >> "$CALLS"
touch "$UPGRADE_CALLED"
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
    fixture_bin = tmp_path / 'fixtures' / 'upstream'
    fixture_bin.mkdir(parents=True)
    upgrade_stub = fixture_bin / 'upgrade-server.sh'
    upgrade_stub.write_text((binpath / 'upgrade-server').read_text())
    upgrade_stub.chmod(0o755)
    env = dict(os.environ, PATH=f'{binpath}:{os.environ["PATH"]}', CALLS=str(log), CHANGED=str(int(changed)), UPGRADE_OK=str(int(upgrade_ok)), STATUS_FAULT=status_fault, UPGRADE_CALLED=str(tmp_path/'upgrade-called'), SERVER_PHASE_ATTEMPTS='1', E2E_RESULT_DIR=str(tmp_path/'result'), SERVER_FIXTURE_WORKDIR=str(work), SERVER_BASELINE_VERSION='0.82.0', SERVER_CANDIDATE_VERSION='0.84.0', PEER_CONTAINER='nbref-test', PEER_OVERLAY_IP='100.1.2.3', NB_MANAGEMENT_URL='http://127.0.0.1', FIXTURE_PAT=str(tmp_path/'pat'))
    result = subprocess.run(['bash', str(phase_script), str(state), '100.4.5.6'], env=env, capture_output=True, text=True, timeout=15)
    calls = log.read_text() if log.exists() else ''
    partial = tmp_path/'result'/'e2e-result.json'
    return result, calls, state, json.loads(partial.read_text()) if partial.exists() else None


def test_client_marker_gates_server_migration_and_reference_continuity(tmp_path):
    result, calls, state, partial = phase(tmp_path)
    assert result.returncode == 0, result.stderr
    assert calls.count('docker exec') == 2
    assert calls.count('reference-peer-id') == 2
    assert calls.count('baseline-peer-id') == 2
    assert calls.index('reference-peer-id') < calls.index('upgrade ') < calls.rindex('reference-peer-id')
    assert (state/'config'/'continue-server-upgrade').exists()
    assert partial is None


def test_missing_marker_never_migrates_or_resumes(tmp_path):
    result, calls, state, partial = phase(tmp_path, marker=False)
    assert result.returncode != 0 and 'upgrade ' not in calls
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'client_phase_timeout'}


def test_failed_server_migration_emits_sanitized_partial_without_resume(tmp_path):
    result, calls, state, partial = phase(tmp_path, upgrade_ok=False)
    assert result.returncode != 0 and 'upgrade ' in calls
    assert not (state/'config'/'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'server_transition_failed'}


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


def test_wrong_reference_version_or_ip_before_or_after_fails(tmp_path):
    for position, reason in [('before', 'reference_before_invalid'), ('after', 'reference_after_changed')]:
        location = tmp_path / position
        location.mkdir()
        result, _, state, partial = phase(location, status_fault=position)
        assert result.returncode != 0
        assert not (state/'config'/'continue-server-upgrade').exists()
        assert partial is not None and partial['server_migration_reason'] == reason
