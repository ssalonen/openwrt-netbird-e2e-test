#!/usr/bin/env python3
"""Contract tests for the disposable OpenWrt QEMU NetBird harness."""
from pathlib import Path
import os
import subprocess
import tempfile

HARNESS = Path(__file__).resolve().with_name("harness.sh")

def run_serial_verdict(records, mode='fresh_install', serial_rc=0):
    """Run the actual post-collector gate without QEMU or root privileges."""
    runtime = HARNESS.read_text()
    gate = runtime.split("    tr -d '\\r' < \"$state/console.log\"", 1)[1]
    gate = "    tr -d '\\r' < \"$state/console.log\"" + gate.split('    if [[ -n ${E2E_RESULT_DIR:-} ]]', 1)[0]
    with tempfile.TemporaryDirectory() as temp:
        state = Path(temp)
        (state / 'console.log').write_bytes(records)
        env = os.environ.copy()
        env.update(state=str(state), root=str(HARNESS.parent), serial_rc=str(serial_rc),
                   VERSION_UPGRADE_APK='candidate.apk' if mode == 'version_upgrade' else '',
                   UPGRADE_APK='candidate.apk' if mode == 'conffile_upgrade' else '')
        return subprocess.run(['bash', '-euo', 'pipefail', '-c', gate],
                              env=env, text=True, capture_output=True)

def test_console_transport_summary_never_prints_secret_bearing_matching_records():
    secret = 'SETUP_KEY=synthetic-secret'
    for mode in ('fresh_install', 'conffile_upgrade', 'version_upgrade'):
        with_mode = [b'P2P-OVERLAY-PASS', b'RELAY-OVERLAY-PASS']
        if mode == 'conffile_upgrade':
            with_mode.append(b'CONFFILE-UPGRADE-PASS')
        if mode == 'version_upgrade':
            import importlib.util
            spec = importlib.util.spec_from_file_location('guest_failure', HARNESS.with_name('guest-failure.py'))
            assert spec is not None and spec.loader is not None
            guest_failure = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(guest_failure)
            with_mode += [marker.encode().replace(b'E2E-BASELINE-VERSION:', b'E2E-BASELINE-VERSION: 0.82.0')
                          .replace(b'E2E-CLIENT-VERSION:', b'E2E-CLIENT-VERSION: 0.84.0')
                          .replace(b'E2E-GUEST-VERSION:', b'E2E-GUEST-VERSION: 0.84.0')
                          for marker in guest_failure.PHASE_MARKERS]
        records = (secret + ' Connection type: P2P\r\n' +
                   secret + ' Connection type: Relayed\r\n').encode() + b'\n'.join(with_mode) + b'\n'
        result = run_serial_verdict(records, mode)
        assert result.returncode == 0, (mode, result.stderr)
        assert secret not in result.stdout + result.stderr
        assert 'Connection type: P2P' in result.stdout
        assert 'Connection type: Relayed' in result.stdout

def test_final_python_guest_failure_is_sanitized_without_false_success():
    records = (b'setup-key=SyntheticNeverShow\nUPGRADE-CLIENT-PHASE-READY\n'
               b'UPGRADE-SERVER-P2P-PASS\nFAIL: status-transport-invalid\n'
               b'FAIL: arbitrary secret=SyntheticNeverShow\n')
    result = run_serial_verdict(records, mode='version_upgrade', serial_rc=1)
    assert result.returncode != 0
    assert 'FAIL: status-transport-invalid' in result.stderr
    assert 'SyntheticNeverShow' not in result.stdout + result.stderr
    assert 'RELAY-OVERLAY-PASS' not in result.stdout


def test_failed_fresh_and_conffile_serial_gates_do_not_dump_raw_console():
    secret = 'SETUP_KEY=synthetic-secret'
    for mode in ('fresh_install', 'conffile_upgrade'):
        result = run_serial_verdict((secret + ' Connection type: P2P\n').encode(), mode, serial_rc=1)
        assert result.returncode != 0
        assert secret not in result.stdout + result.stderr


def test_harness_has_separate_image_build_and_tap_only_run_modes():
    text = HARNESS.read_text()
    assert 'case "$mode" in' in text
    assert 'build-image)' in text
    assert 'run)' in text


def test_image_build_indexes_pr_package_before_imagebuilder_runs():
    text = HARNESS.read_text()
    build = text.split('build-image)', 1)[1].split(';;', 1)[0]
    assert 'mkndx' in build
    assert '--output' in build
    assert 'local-repository' in build
    assert 'netbird-*.apk' in build


def test_image_build_trusts_the_explicit_sdk_public_key():
    text = HARNESS.read_text()
    build = text.split('build-image)', 1)[1].split(';;', 1)[0]
    assert 'SDK_PUBLIC_KEY' in build
    assert 'keys/' in build


def test_image_build_resigns_only_the_local_copy_with_sdk_key():
    text = HARNESS.read_text()
    build = text.split('build-image)', 1)[1].split(';;', 1)[0]
    assert 'SDK_PRIVATE_KEY' in build
    assert 'adbsign --allow-untrusted --reset-signatures' in build
    assert 'mkndx' in build
    assert '--sign-key' in build


def test_runtime_mode_has_no_user_nat_netdev():
    text = HARNESS.read_text()
    runtime = text.split('run)', 1)[1].rsplit('\n*)', 1)[0]
    assert '-netdev user' not in runtime
    assert 'ifname="$tap"' in runtime


def test_runtime_mode_normalizes_serial_crlf_before_assertions():
    text = HARNESS.read_text()
    assert "tr -d '\\r'" in text


def test_runtime_requires_explicit_enrollment_and_payload_inputs():
    text = HARNESS.read_text()
    runtime = text.split('run)', 1)[1].rsplit('\n*)', 1)[0]
    for required in ('NB_SETUP_KEY', 'NB_MANAGEMENT_URL', 'PEER_OVERLAY_IP'):
        assert required in runtime


def test_runtime_uses_ephemeral_readonly_9p_share_not_guest_fw_cfg_sysfs():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    guest = HARNESS.with_name('guest-e2e.sh').read_text()
    boot = HARNESS.parent.joinpath('image-overlay/etc/rc.local').read_text()
    assert '-fsdev local' in runtime
    assert 'readonly=on' in runtime
    assert 'mount -t 9p' in boot
    assert 'qemu_fw_cfg' not in guest
    assert '/mnt/e2e/setup-key' in guest


def test_guest_cli_rejects_unmounted_share_without_shell_fallback():
    with tempfile.TemporaryDirectory() as temp:
        result = subprocess.run(['python3', '-c',
                                 'import sys; from pathlib import Path; from guest_e2e import main; sys.exit(main(Path(sys.argv[1])))', temp],
                                cwd=HARNESS.parent, capture_output=True, text=True)
        assert result.returncode != 0
        assert result.stderr == 'FAIL: payload-invalid\n'
        assert 'guest-e2e.sh' not in result.stdout + result.stderr


def test_runtime_requires_separate_p2p_and_relay_evidence():
    records = b'Connection type: P2P\nP2P-OVERLAY-PASS\nE2E-GUEST-VERSION: 0.84.0\n'
    result = run_serial_verdict(records)
    assert result.returncode != 0
    assert run_serial_verdict(records + b'Connection type: Relayed\nRELAY-OVERLAY-PASS\n').returncode == 0


def test_runtime_emits_machine_readable_evidence_only_after_assertions():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    self_check = runtime.index("grep -Fx 'RELAY-OVERLAY-PASS'")
    result = runtime.index('E2E_RESULT_DIR')
    assert self_check < result
    assert '"p2p_connection":true' in runtime
    assert '"relay_payload":true' in runtime


def test_runtime_versions_come_from_guest_and_reference_peer():
    guest = HARNESS.with_name('guest-e2e.sh').read_text()
    runtime = HARNESS.read_text()
    launcher = HARNESS.with_name('run-e2e.sh').read_text()
    assert 'E2E-GUEST-VERSION:' in guest
    assert 'Daemon version:' in guest
    assert 'REFERENCE_NETBIRD_VERSION=' in launcher
    assert 'Daemon version:' in launcher
    assert 'E2E-GUEST-VERSION:' in runtime
    assert '"guest_version"' in runtime and '"reference_version"' in runtime


def test_conffile_upgrade_bakes_base_package_in_an_enlarged_rootfs():
    build = HARNESS.with_name('build-image.sh').read_text()
    assert 'BASE_PACKAGES_REF' in build
    assert 'base_release' in build
    assert 'upgrade-netbird.apk' in build
    assert 'ROOTFS_PARTSIZE=256' in build


def test_conffile_upgrade_checks_modes_without_a_stat_applet():
    guest = HARNESS.with_name('guest-e2e.sh').read_text()
    assert 'stat -c' not in guest
    assert "ls -ld /etc/netbird/certs | awk '{print $1}'" in guest
    assert "ls -ld /etc/netbird/certs/device.key | awk '{print $1}'" in guest


def test_runtime_mounts_candidate_package_only_for_conffile_upgrade():
    runtime = HARNESS.read_text()
    launcher = HARNESS.with_name('run-e2e.sh').read_text()
    assert 'UPGRADE_APK' in runtime
    assert 'upgrade-netbird.apk' in runtime
    assert 'CONFFILE_UPGRADE_APK' in launcher


def test_guest_checks_certificate_files_survive_the_package_upgrade():
    guest = HARNESS.with_name('guest-e2e.sh').read_text()
    assert 'CONFFILE-UPGRADE-PASS' in guest
    assert '/etc/netbird/certs/device.pem' in guest
    assert 'apk add --allow-untrusted /mnt/e2e/upgrade-netbird.apk' in guest


def test_version_upgrade_has_separate_baseline_enrollment_and_reboot_path():
    guest = HARNESS.with_name('guest-version-upgrade.sh').read_text()
    runtime = HARNESS.read_text()
    assert 'version-upgrade' in HARNESS.with_name('guest-e2e.sh').read_text()
    assert 'VERSION_UPGRADE_APK' in runtime
    assert 'UPGRADE-BASELINE-READY' in guest
    assert 'VERSION-UPGRADE-PASS' in guest
    assert 'reboot' in guest
    assert 'upgrade-netbird.apk' in runtime
    assert 'peer-identity.py' in runtime


def test_peer_identity_uses_authenticated_fixture_api_not_private_key():
    identity = HARNESS.with_name('peer-identity.py').read_text()
    assert '/api/peers' in identity
    assert 'Authorization' in identity
    assert 'PrivateKey' not in identity


def test_baseline_version_result_comes_from_live_guest_marker():
    guest = HARNESS.with_name('guest-version-upgrade.sh').read_text()
    runtime = HARNESS.read_text()
    assert 'E2E-BASELINE-VERSION: $baseline_measured' in guest
    assert 'baseline_version=$(sed -nE' in runtime
    assert '"$REFERENCE_NETBIRD_VERSION" "$reference_after_version" "$baseline_version" "$client_version"' in runtime


def test_failed_baseline_checkpoint_prints_only_sanitized_guest_failure():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    assert 'guest-failure.py' in runtime
    assert 'baseline checkpoint missing' in runtime
    guest = HARNESS.with_name('guest-version-upgrade.sh').read_text()
    assert 'UPGRADE-STAGE: baseline-package' in guest
    assert 'UPGRADE-STAGE: baseline-enrollment' in guest


def test_version_mode_wires_only_owned_fixture_and_guest_phase_gate():
    runtime = HARNESS.read_text()
    launcher = HARNESS.with_name('run-e2e.sh').read_text()
    assert 'SERVER_FIXTURE_WORKDIR="$work"' in launcher
    assert 'SERVER_BASELINE_VERSION="$fixture_version"' in launcher
    assert 'SERVER_CANDIDATE_VERSION="$version"' in launcher
    assert 'server-phase.sh' in runtime
    assert 'SERVER_SERIAL_PID="$serial_pid"' in runtime
    assert 'continue-server-upgrade' not in launcher


def test_final_version_result_contains_verified_server_transition():
    runtime = HARNESS.read_text()
    assert '\"server_migration\":true' in runtime
    assert '\"server_before_version\":\"%s\"' in runtime
    assert '\"server_after_version\":\"%s\"' in runtime
    assert '\"server_p2p_payload\":true' in runtime
    assert '\"server_relay_payload\":true' in runtime


def test_staged_result_requires_measured_reference_after_migration():
    runtime = HARNESS.read_text()
    phase = HARNESS.with_name('server-phase.sh').read_text()
    assert 'reference-after-version' in phase
    assert 'reference_final_version=$(bash "$root/server-phase.sh" --verify-final' in runtime
    for field in ('baseline_phase', 'client_phase', 'server_phase', 'candidate_guest_version',
                  'reference_before_version', 'reference_after_version', 'reference_ip_preserved'):
        assert '\"' + field + '\"' in runtime
    assert 'E2E-CLIENT-VERSION: $client_measured' in HARNESS.with_name('guest-version-upgrade.sh').read_text()
    assert 'E2E-CLIENT-VERSION:' in runtime
    assert '"$REFERENCE_NETBIRD_VERSION" "$reference_after_version"' in runtime


def test_staged_result_records_baseline_p2p_separately_from_final_p2p():
    runtime = HARNESS.read_text()
    assert '\"baseline_p2p_connection\":true' in runtime
    assert '\"baseline_p2p_payload\":true' in runtime
    assert 'guest-failure.py" --verify-phases "$state/console.normalized"' in runtime


def test_final_reference_recheck_routes_through_partial_verdict():
    runtime = HARNESS.read_text()
    assert 'server-phase.sh" --verify-final "$state" "$baseline_ip"' in runtime
    after_wait = runtime.split('wait "$serial_pid" || serial_rc=$?', 1)[1]
    before_result = after_wait.split('if [[ -n ${E2E_RESULT_DIR:-} ]]', 1)[0]
    assert 'peer-identity.py' not in before_result
    assert 'reference_status=$(docker exec' not in before_result


def test_server_phase_nonce_files_are_distinct_and_shared_with_payload():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    for nonce in ('server-p2p-nonce', 'server-relay-nonce'):
        assert f'"$state/config/{nonce}"' in runtime
        assert f'"$state/{nonce}"' in runtime
    assert 'server_p2p_nonce' in runtime and 'server_relay_nonce' in runtime
    assert 'guest-failure.py" --verify-phases "$state/console.normalized"' in runtime


def test_warmup_payload_is_disposable_and_not_any_phase_proof():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    assert 'warmup_nonce="$(openssl rand -hex 24)"' in runtime
    assert '"$warmup_nonce"' in runtime.split('nonces=(', 1)[1].split(')', 1)[0]
    assert '"$warmup_nonce" > "$state/warmup-nonce"' in runtime
    assert '"$warmup_nonce" > "$state/config/warmup-nonce"' not in runtime
    assert 'warmup-nonce' not in HARNESS.with_name('guest-version-upgrade.sh').read_text()


def test_final_proof_is_gated_on_host_and_markers_are_checked():
    runtime = HARNESS.read_text().split('run)', 1)[1].rsplit('\n*)', 1)[0]
    assert 'server-phase.sh' in runtime
    for marker in ('UPGRADE-CLIENT-PHASE-READY', 'UPGRADE-SERVER-P2P-PASS',
                   'UPGRADE-SERVER-RELAY-PASS'):
        assert marker in runtime
    after_server = runtime.split('server-phase.sh', 1)[1]
    assert 'wait "$serial_pid"' in after_server
    assert after_server.index('wait "$serial_pid"') < after_server.index('UPGRADE-SERVER-P2P-PASS')


if __name__ == '__main__':
    test_harness_has_separate_image_build_and_tap_only_run_modes()
    test_image_build_indexes_pr_package_before_imagebuilder_runs()
    test_image_build_trusts_the_explicit_sdk_public_key()
    test_image_build_resigns_only_the_local_copy_with_sdk_key()
    test_runtime_mode_has_no_user_nat_netdev()
    test_runtime_mode_normalizes_serial_crlf_before_assertions()
    test_runtime_requires_explicit_enrollment_and_payload_inputs()
    test_runtime_uses_ephemeral_readonly_9p_share_not_guest_fw_cfg_sysfs()
    test_guest_cli_rejects_unmounted_share_without_shell_fallback()
    test_runtime_requires_separate_p2p_and_relay_evidence()
    test_final_python_guest_failure_is_sanitized_without_false_success()
    test_runtime_emits_machine_readable_evidence_only_after_assertions()
    test_runtime_versions_come_from_guest_and_reference_peer()
    test_conffile_upgrade_bakes_base_package_in_an_enlarged_rootfs()
    test_conffile_upgrade_checks_modes_without_a_stat_applet()
    test_runtime_mounts_candidate_package_only_for_conffile_upgrade()
    test_guest_checks_certificate_files_survive_the_package_upgrade()
    test_version_upgrade_has_separate_baseline_enrollment_and_reboot_path()
    test_peer_identity_uses_authenticated_fixture_api_not_private_key()
    test_baseline_version_result_comes_from_live_guest_marker()
    test_failed_baseline_checkpoint_prints_only_sanitized_guest_failure()
    print('PASS: QEMU NetBird harness contract')
