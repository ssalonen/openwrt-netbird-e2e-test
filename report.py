#!/usr/bin/env python3
"""Human-readable, fail-closed CI evidence for both OpenWrt guest architectures."""
import json
import os
import re
import sys
from pathlib import Path

GATES = [('p2p_connection', 'P2P connection'), ('p2p_payload', 'P2P overlay payload'),
         ('relay_connection', 'Relayed connection'), ('relay_payload', 'Relayed overlay payload')]
UPGRADE_GATES = [('baseline_enrolled', 'Baseline enrollment'), ('in_place_apk', 'In-place APK upgrade'),
                 ('state_preserved', 'State files preserved'), ('identity_preserved', 'Peer identity preserved'),
                 ('ip_preserved', 'NetBird IP preserved'), ('keyless_reconnect', 'Keyless reconnect'),
                 ('reboot_reconnect', 'Same-disk reboot/reconnect'),
                 ('upgrade_p2p_payload', 'Post-upgrade P2P payload'),
                 ('upgrade_relay_payload', 'Post-upgrade relay payload')]
STAGES = [('baseline_phase', 'Baseline (old guest / old server / old reference)'),
          ('client_phase', 'Client-only (new guest / old server / old reference)'),
          ('server_phase', 'Server-only (new guest / new server / old reference)')]
MIGRATION_REASONS = frozenset(('client_phase_timeout', 'client_guest_failure', 'client_collector_exit',
                               'client_phase_invalid',
                               'reference_before_invalid', 'guest_identity_changed',
                               'server_transition_failed', 'server_image_invalid', 'reference_after_changed',
                               'reference_final_changed', 'resume_signal_failed',
                               'cleanup_failed', 'baseline_phase_timeout', 'baseline_guest_failure',
                               'baseline_collector_exit', 'baseline_phase_invalid',
                               'final_phase_invalid', 'final_phase_timeout',
                               'final_guest_failure', 'final_collector_exit', 'serial_invalid'))
MIGRATION_STAGES = frozenset(('preflight', 'compose_before', 'inspect_before', 'override_write',
                               'compose_after', 'config_invariant', 'recreate', 'verify_health',
                               'verify_health_no_container', 'verify_health_inspect_failed',
                               'verify_health_image_mismatch', 'verify_health_mounts_changed',
                               'verify_health_not_running', 'verify_health_unhealthy',
                               'verify_health_http_curl_failed', 'verify_health_api_invalid',
                               'verify_health_api_not_ready', 'verify_health_http_status',
                               'verify_health_network_invalid', 'verify_health_malformed_json'))


def render_arch(selection, provenance, result, arch, runtime, cleanup):
    if provenance and provenance['pr_commit'] != selection['head_sha']:
        raise ValueError('PR commit mismatch between selection and build provenance')
    if provenance and provenance['arch'] != arch:
        raise ValueError('architecture mismatch in build provenance')
    versions = {}
    for key in ('guest_version', 'reference_version'):
        value = result.get(key, '')
        versions[key] = value if isinstance(value, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value) else None
    upgrading = selection.get('mode') == 'version_upgrade'
    upgrade_ok = True
    if upgrading:
        try:
            base = (tuple(map(int, selection['base_version'].split('.'))), int(selection['base_release']))
            candidate = (tuple(map(int, provenance['netbird_package_version'].split('.'))), int(provenance['netbird_package_release']))
            upgrade_ok = (candidate[0] > base[0] and provenance['base_commit'] == selection['base_sha'] and
                          selection.get('before_source') in ('live_master', 'explicit') and
                          re.fullmatch(r'[a-f0-9]{40}', selection.get('live_master_sha', '')) is not None and
                          provenance.get('before_source') == selection['before_source'] and
                          provenance.get('live_master_sha') == selection['live_master_sha'] and
                          (selection['before_source'] != 'live_master' or
                           selection['base_sha'] == selection['live_master_sha']) and
                          (selection['before_source'] != 'explicit' or
                           selection['base_sha'] != selection['live_master_sha']) and
                          provenance['netbird_package_version'] == selection['candidate_version'] and
                          provenance['netbird_package_release'] == selection['candidate_release'] and
                          provenance['base_package_version'] == selection['base_version'] and
                          provenance['base_package_release'] == selection['base_release'] and
                          re.fullmatch(r'[a-f0-9]{64}', provenance['baseline_apk_sha256']) is not None and
                          re.fullmatch(r'[a-f0-9]{64}', provenance['baked_baseline_apk_sha256']) is not None and
                          re.fullmatch(r'[a-f0-9]{64}', provenance['upgrade_apk_sha256']) is not None and
                          provenance['upgrade_apk_sha256'] == provenance['netbird_apk_sha256'] and
                          result.get('baseline_version') == selection['base_version'] and
                          result.get('candidate_guest_version') == selection['candidate_version'] and
                          result.get('server_before_version') == selection['base_version'] and
                          result.get('server_after_version') == selection['candidate_version'] and
                          result.get('reference_before_version') == selection['base_version'] and
                          result.get('reference_after_version') == selection['base_version'] and
                          result.get('reference_version') == result['reference_after_version'] and
                          result.get('version_upgrade') is True and
                          result.get('baseline_p2p_connection') is True and
                          result.get('baseline_p2p_payload') is True and
                          all(result.get(key) is True for key, _ in UPGRADE_GATES) and
                          all(result.get(key) is True for key, _ in STAGES) and
                          all(result.get(key) is True for key in (
                              'server_migration', 'server_p2p_payload', 'server_relay_payload',
                              'reference_ip_preserved', 'reference_identity_preserved',
                              'guest_identity_preserved')))
        except (KeyError, ValueError, TypeError, AttributeError):
            upgrade_ok = False
    passed = bool(provenance and runtime == 'success' and cleanup == 'success' and upgrade_ok and
                  all(result.get(key) is True for key, _ in GATES) and all(versions.values()) and
                  versions['guest_version'] == provenance.get('netbird_package_version') and
                  versions['reference_version'] == (provenance.get('base_package_version') if upgrading
                                                    else provenance.get('netbird_package_version')))
    lines = [f'## {arch} — NetBird package E2E',
             f"- **PR:** [PR #{selection['pr_number']}]({selection['pr_url']})",
             f"- **Target branch:** `{selection['base_branch']}`",
             f"- **PR commit:** `{selection['head_sha']}`",
             f"- **OpenWrt line:** `{selection['release']}`"]
    if provenance:
        lines.extend([f"- **Guest firmware:** `{provenance['firmware_version']}`",
                      f"- **OpenWrt firmware commit:** `{provenance['firmware_commit']}`"])
        for key, label in [('sdk', 'SDK'), ('imagebuilder', 'ImageBuilder')]:
            tool = provenance[key]
            lines.extend([f"- **{label}:** [{tool['filename']}]({tool['url']})",
                          f"- **{label} SHA-256:** `{tool['sha256']}`"])
        if not upgrading:
            lines.extend([f"- **NetBird APK version:** `{provenance.get('netbird_package_version', 'unavailable')}`",
                          f"- **NetBird APK SHA-256:** `{provenance['netbird_apk_sha256']}`"])
        lines.append(f"- **Baked guest image SHA-256:** `{provenance['guest_image']['sha256']}`")
    else:
        lines.append('- **Build provenance:** unavailable (build/download failed)')
    if upgrading:
        source = selection.get('before_source', 'live_master')
        heading = ('Explicit historical master commit → PR head' if source == 'explicit'
                   else 'Live master → PR head')
        lines.extend(['', f'### Version upgrade ({heading})',
                      f"- **Before-state source:** `{source}`",
                      f"- **Master at selection:** `{selection.get('live_master_sha', 'unavailable')}`",
                      f"- **Baseline commit:** `{selection.get('base_sha', 'unavailable')}`",
                      f"- **Baseline package:** `{selection.get('base_version', 'unavailable')}-r{selection.get('base_release', 'unavailable')}`",
                      f"- **Baseline SDK-built APK SHA-256:** `{provenance.get('baseline_apk_sha256', 'unavailable')}`",
                      f"- **Baseline ImageBuilder-signed APK SHA-256:** `{provenance.get('baked_baseline_apk_sha256', 'unavailable')}`",
                      f"- **Candidate package:** `{provenance.get('netbird_package_version', 'unavailable')}-r{provenance.get('netbird_package_release', 'unavailable')}`",
                      f"- **Candidate PR-head APK SHA-256:** `{provenance.get('upgrade_apk_sha256', 'unavailable')}`"])
        base_version = selection.get('base_version')
        candidate_version = selection.get('candidate_version')
        source_valid = (selection.get('before_source') in ('live_master', 'explicit') and
                        re.fullmatch(r'[a-f0-9]{40}', selection.get('base_sha', '')) is not None and
                        re.fullmatch(r'[a-f0-9]{40}', selection.get('live_master_sha', '')) is not None and
                        provenance.get('base_commit') == selection['base_sha'] and
                        provenance.get('before_source') == selection['before_source'] and
                        provenance.get('live_master_sha') == selection['live_master_sha'] and
                        (selection['base_sha'] == selection['live_master_sha']) ==
                        (selection['before_source'] == 'live_master'))
        baseline_stage = (cleanup == 'success' and source_valid and result.get('version_upgrade') is True and
                          result.get('baseline_phase') is True and
                          result.get('baseline_enrolled') is True and
                          result.get('baseline_p2p_connection') is True and
                          result.get('baseline_p2p_payload') is True and
                          result.get('baseline_version') == base_version and
                          result.get('server_before_version') == base_version and
                          result.get('reference_before_version') == base_version and
                          provenance.get('base_package_version') == base_version and
                          provenance.get('base_package_release') == selection.get('base_release') and
                          re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', base_version or '') is not None and
                          re.fullmatch(r'[0-9]+', str(selection.get('base_release', ''))) is not None and
                          all(re.fullmatch(r'[a-f0-9]{64}', provenance.get(key, '')) is not None
                              for key in ('baseline_apk_sha256', 'baked_baseline_apk_sha256')))
        candidate_valid = (provenance.get('netbird_package_release') == selection.get('candidate_release') and
                           re.fullmatch(r'[0-9]+', str(selection.get('candidate_release', ''))) is not None and
                           all(re.fullmatch(r'[a-f0-9]{64}', provenance.get(key, '')) is not None
                               for key in ('upgrade_apk_sha256', 'netbird_apk_sha256')) and
                           provenance.get('upgrade_apk_sha256') == provenance.get('netbird_apk_sha256'))
        client_stage = (baseline_stage and candidate_valid and result.get('client_phase') is True and
                        result.get('candidate_guest_version') == candidate_version and
                        provenance.get('netbird_package_version') == candidate_version and
                        all(result.get(key) is True for key, _ in UPGRADE_GATES))
        server_stage = (client_stage and runtime == 'success' and
                        result.get('server_phase') is True and
                        result.get('server_migration') is True and
                        result.get('server_after_version') == candidate_version and
                        result.get('reference_after_version') == base_version and
                        versions['reference_version'] == base_version and
                        versions['guest_version'] == candidate_version and
                        all(result.get(key) is True for key in (
                            'server_p2p_payload', 'server_relay_payload',
                            'reference_ip_preserved', 'reference_identity_preserved',
                            'guest_identity_preserved')) and
                        all(result.get(key) is True for key, _ in GATES))
        for (_, label), stage_ok in zip(STAGES, (baseline_stage, client_stage, server_stage)):
            lines.append(f'- {label}: {"PASS" if stage_ok else "FAIL"}')
        reason = result.get('server_migration_reason')
        if result.get('server_migration') is False and isinstance(reason, str) and reason in MIGRATION_REASONS:
            lines.append(f'- Server migration failure: {reason}')
            stage = result.get('server_migration_stage')
            if runtime != 'success' and cleanup == 'success' and isinstance(stage, str) and (
                    (reason == 'reference_after_changed' and stage in ('status-check', 'identity-compare')) or
                    (reason == 'server_transition_failed' and stage in MIGRATION_STAGES)):
                lines.append(f'- Server migration stage: {stage}')
        lines.extend([f"- **Baseline guest daemon:** `{result.get('baseline_version', 'unavailable') if result.get('baseline_version') == selection.get('base_version') else 'unavailable'}`",
                      f"- **Candidate guest daemon:** `{versions['guest_version'] or 'unavailable'}`",
                      f"- **Server image before:** `{result.get('server_before_version') if result.get('server_before_version') == selection.get('base_version') else 'unavailable'}`",
                      f"- **Server image after:** `{result.get('server_after_version') if result.get('server_after_version') == selection.get('candidate_version') else 'unavailable'}`",
                      f"- **Reference daemon before:** `{result.get('reference_before_version') if result.get('reference_before_version') == selection.get('base_version') else 'unavailable'}`",
                      f"- **Reference daemon after:** `{result.get('reference_after_version') if result.get('reference_after_version') == selection.get('base_version') else 'unavailable'}`",
                      f"- Reference IP preserved: {'PASS' if cleanup == 'success' and result.get('reference_ip_preserved') is True else 'FAIL'}",
                      f"- Reference ID preserved: {'PASS' if cleanup == 'success' and result.get('reference_identity_preserved') is True else 'FAIL'}",
                      f"- Guest ID preserved: {'PASS' if cleanup == 'success' and result.get('guest_identity_preserved') is True else 'FAIL'}"])
        for key, label in UPGRADE_GATES:
            lines.append(f'- {label}: {"PASS" if runtime == "success" and cleanup == "success" and upgrade_ok and result.get(key) is True else "FAIL"}')
    lines.extend([f"- **OpenWrt guest NetBird:** `{versions['guest_version'] or 'unavailable'}`",
                  f"- **Docker reference NetBird:** `{versions['reference_version'] or 'unavailable'}`",
                  '', '### Assertions'])
    for key, label in GATES:
        lines.append(f'- {label}: {"PASS" if runtime == "success" and cleanup == "success" and result.get(key) is True else "FAIL"}')
    lines.extend([f'- Cleanup: {"PASS" if cleanup == "success" else "FAIL"}',
                  f'- **Overall: {"PASS" if passed else "FAIL"}**', ''])
    return '\n'.join(lines), passed


def read_optional(path):
    return json.loads(Path(path).read_text()) if Path(path).is_file() else {}


def arch_report(args):
    selection_path, provenance_path, result_path, destination, arch, runtime, cleanup = args
    selection = read_optional(selection_path)
    if not selection:
        selection = {'pr_number': 'unknown', 'pr_url': '#', 'base_branch': 'unknown',
                     'head_sha': 'unknown', 'release': 'unknown'}
    provenance = read_optional(provenance_path)
    result = read_optional(result_path)
    try:
        text, passed = render_arch(selection, provenance, result, arch, runtime, cleanup)
    except (KeyError, ValueError) as error:
        text, passed = f'## {arch} — NetBird package E2E\n\n**Overall: FAIL** — {error}\n', False
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text)
    destination.with_suffix('.json').write_text(json.dumps({'arch': arch, 'pr_commit': selection['head_sha'],
                                                            'mode': selection.get('mode', 'fresh_install'),
                                                            'base_commit': selection.get('base_sha') if selection.get('mode') == 'version_upgrade' else None,
                                                            'passed': passed}, indent=2) + '\n')
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
            summary.write(text)
    print(text)


def aggregate(args):
    source, destination = map(Path, args)
    sections = ['# NetBird OpenWrt E2E report', '']
    verdicts = []
    for arch in ('x86_64', 'arm64'):
        report = source / f'test-report-{arch}.md'
        verdict = source / f'test-report-{arch}.json'
        build = read_optional(source / f'build-result-{arch}.json')
        if report.is_file() and verdict.is_file():
            sections.append(report.read_text())
            verdicts.append(json.loads(verdict.read_text()))
        else:
            detail = str(build.get('detail', 'test report missing (build or E2E did not run)')).replace('\n', ' ')[:300]
            lines = [f'## {arch}', '', f'**Overall: FAIL** — {detail}']
            if build:
                lines.extend([f"- PR #{build.get('pr_number', 'unknown')} → `{build.get('base_branch', 'unknown')}`",
                              f"- PR commit: `{build.get('pr_commit', 'unknown')}`",
                              f"- Guest firmware version: `{build.get('firmware_version') or 'unavailable'}`"])
                for kind, label in (('sdk', 'SDK'), ('imagebuilder', 'ImageBuilder')):
                    tool = build.get(kind)
                    if tool:
                        lines.extend([f"- {label}: [{tool['filename']}]({tool['url']})",
                                      f"- {label} SHA-256: `{tool['sha256']}`"])
                lines.append('- Guest image: not built')
            sections.append('\n'.join(lines) + '\n')
    passed = (len(verdicts) == 2 and all(v['passed'] for v in verdicts) and
              len({v['pr_commit'] for v in verdicts}) == 1 and
              len({v.get('mode', 'fresh_install') for v in verdicts}) == 1 and
              len({v.get('base_commit') for v in verdicts}) == 1 and
              {v['arch'] for v in verdicts} == {'x86_64', 'arm64'})
    sections.append(f'**Both architectures: {"PASS" if passed else "FAIL"}**\n')
    text = '\n'.join(sections)
    destination.write_text(text)
    if os.environ.get('GITHUB_STEP_SUMMARY'):
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a') as summary:
            summary.write(text)
    print(text)
    if not passed:
        sys.exit(1)


if __name__ == '__main__':
    if len(sys.argv) == 9 and sys.argv[1] == 'arch':
        arch_report(sys.argv[2:])
    elif len(sys.argv) == 4 and sys.argv[1] == 'aggregate':
        aggregate(sys.argv[2:])
    else:
        sys.exit('usage: report.py arch selection provenance result destination arch runtime cleanup | aggregate dir destination')
