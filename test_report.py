#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name('report.py')
spec = importlib.util.spec_from_file_location('report', MODULE)
report = importlib.util.module_from_spec(spec)
spec.loader.exec_module(report)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.selection = {'pr_number': 30896, 'pr_url': 'https://github.com/openwrt/packages/pull/30896',
                          'base_branch': 'master', 'head_sha': 'a' * 40, 'release': 'snapshot'}
        self.provenance = {'arch': 'x86_64', 'pr_commit': 'a' * 40,
                           'firmware_version': 'r37901-2777161847', 'firmware_commit': 'b' * 40,
                           'sdk': {'filename': 'openwrt-sdk.tar.zst', 'sha256': 'c' * 64,
                                   'url': 'https://downloads.openwrt.org/sdk.tar.zst'},
                           'imagebuilder': {'filename': 'openwrt-imagebuilder.tar.zst', 'sha256': 'd' * 64,
                                            'url': 'https://downloads.openwrt.org/ib.tar.zst'},
                           'guest_image': {'sha256': 'e' * 64}, 'netbird_apk_sha256': 'f' * 64,
                           'netbird_package_version': '0.81.4'}
        self.result = {'p2p_connection': True, 'p2p_payload': True,
                       'relay_connection': True, 'relay_payload': True,
                       'guest_version': '0.81.4', 'reference_version': '0.81.4'}

    def test_readable_report_includes_source_tools_and_all_gates(self):
        text, verdict = report.render_arch(self.selection, self.provenance, self.result,
                                           'x86_64', 'success', 'success')
        self.assertTrue(verdict)
        for detail in ('PR #30896', 'master', 'a' * 40, 'r37901-2777161847', 'b' * 40,
                       'openwrt-sdk.tar.zst', 'c' * 64, 'openwrt-imagebuilder.tar.zst',
                       'd' * 64, 'e' * 64, 'f' * 64, 'P2P connection: PASS',
                       'P2P overlay payload: PASS', 'Relayed connection: PASS',
                       'Relayed overlay payload: PASS', 'Cleanup: PASS'):
            self.assertIn(detail, text)

    def test_runtime_peer_versions_are_visible(self):
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'success')
        self.assertTrue(passed)
        self.assertIn('**OpenWrt guest NetBird:** `0.81.4`', text)
        self.assertIn('**Docker reference NetBird:** `0.81.4`', text)

    def test_missing_or_malformed_peer_version_fails_closed(self):
        self.result['guest_version'] = ''
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.result['guest_version'] = '0.81.4\nSETUP_KEY=secret'
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)

    def test_guest_runtime_version_must_match_pr_package(self):
        self.result['guest_version'] = '0.82.0'
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.assertIn('NetBird APK version', text)

    def test_fresh_and_conffile_reject_wrong_measured_reference_version(self):
        for mode in ('fresh_install', 'conffile_upgrade'):
            with self.subTest(mode=mode):
                self.selection['mode'] = mode
                self.result['reference_version'] = '0.80.0'
                _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                               'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.result['reference_version'] = '0.81.4'
                _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                               'x86_64', 'success', 'success')
                self.assertTrue(passed)

    def test_version_upgrade_requires_distinct_evidence_and_newer_build(self):
        self.selection.update(mode='version_upgrade', base_sha='b' * 40,
                              before_source='live_master', live_master_sha='b' * 40,
                              base_version='0.80.0', base_release='1',
                              candidate_version='0.81.4', candidate_release='1')
        self.provenance.update(base_commit='b' * 40, before_source='live_master', live_master_sha='b' * 40,
                               base_package_version='0.80.0',
                               base_package_release='1', netbird_package_release='1',
                               upgrade_apk_sha256='1' * 64, baseline_apk_sha256='2' * 64,
                               netbird_apk_sha256='1' * 64, baked_baseline_apk_sha256='3' * 64)
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.result.update(version_upgrade=True, baseline_enrolled=True, baseline_p2p_connection=True,
                           baseline_p2p_payload=True, in_place_apk=True,
                           state_preserved=True, identity_preserved=True, ip_preserved=True,
                           keyless_reconnect=True, reboot_reconnect=True,
                           upgrade_p2p_payload=True, upgrade_relay_payload=True,
                           baseline_version='0.80.0', reference_version='0.80.0',
                           baseline_phase=True, client_phase=True, server_phase=True,
                           candidate_guest_version='0.81.4', server_migration=True,
                           server_p2p_payload=True, server_relay_payload=True,
                           server_before_version='0.80.0', server_after_version='0.81.4',
                           reference_before_version='0.80.0', reference_after_version='0.80.0',
                           reference_ip_preserved=True, reference_identity_preserved=True,
                           guest_identity_preserved=True)
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                           'x86_64', 'success', 'success')
        self.assertTrue(passed)
        self.assertIn('Docker reference NetBird:** `0.80.0`', text)
        self.result['reference_version'] = '0.81.4'
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.result['reference_version'] = '0.80.0'
        self.assertIn('Version upgrade', text)
        self.assertIn('b' * 40, text)
        self.assertIn('Baseline SDK-built APK SHA-256', text)
        self.assertIn('Baseline ImageBuilder-signed APK SHA-256', text)
        self.assertIn('Candidate PR-head APK SHA-256', text)
        self.selection.update(before_source='explicit', live_master_sha='c' * 40)
        self.provenance.update(before_source='explicit', live_master_sha='c' * 40)
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'success')
        self.assertTrue(passed)
        self.assertIn('Explicit historical master commit', text)
        self.assertIn('c' * 40, text)
        self.provenance['live_master_sha'] = 'd' * 40
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.provenance['live_master_sha'] = 'c' * 40
        self.provenance['base_package_version'] = '0.81.4'
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.selection['base_version'] = '0.81.4'
        self.result['baseline_version'] = '0.81.4'
        self.provenance['base_package_version'] = '0.81.4'
        self.provenance['netbird_package_release'] = '2'
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)

    def test_version_upgrade_rejects_candidate_mismatch_or_missing_gate(self):
        self.selection.update(mode='version_upgrade', base_sha='b' * 40,
                              before_source='live_master', live_master_sha='b' * 40,
                              base_version='0.80.0', base_release='1',
                              candidate_version='0.82.0', candidate_release='1')
        self.provenance.update(base_commit='b' * 40, before_source='live_master', live_master_sha='b' * 40,
                               base_package_version='0.80.0',
                               base_package_release='1', netbird_package_release='1',
                               upgrade_apk_sha256='1' * 64, baseline_apk_sha256='2' * 64,
                               netbird_apk_sha256='1' * 64, baked_baseline_apk_sha256='3' * 64)
        self.result.update(version_upgrade=True, baseline_enrolled=True, baseline_p2p_connection=True,
                           baseline_p2p_payload=True, in_place_apk=True,
                           state_preserved=True, identity_preserved=True, ip_preserved=True,
                           keyless_reconnect=True, reboot_reconnect=True,
                           upgrade_p2p_payload=True, upgrade_relay_payload=True,
                           baseline_version='0.80.0')
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.selection['candidate_version'] = '0.81.4'
        self.result.pop('reboot_reconnect')
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'success')
        self.assertFalse(passed)

    def staged(self):
        self.selection.update(mode='version_upgrade', base_sha='b' * 40,
                              before_source='explicit', live_master_sha='c' * 40,
                              base_version='0.82.0', base_release='1',
                              candidate_version='0.84.0', candidate_release='1')
        self.provenance.update(base_commit='b' * 40, before_source='explicit', live_master_sha='c' * 40,
                               base_package_version='0.82.0', base_package_release='1',
                               netbird_package_version='0.84.0', netbird_package_release='1',
                               upgrade_apk_sha256='1' * 64, baseline_apk_sha256='2' * 64,
                               netbird_apk_sha256='1' * 64, baked_baseline_apk_sha256='3' * 64)
        self.result.update(version_upgrade=True, baseline_enrolled=True, baseline_p2p_connection=True,
                           baseline_p2p_payload=True, in_place_apk=True,
                           state_preserved=True, identity_preserved=True, ip_preserved=True,
                           keyless_reconnect=True, reboot_reconnect=True,
                           upgrade_p2p_payload=True, upgrade_relay_payload=True,
                           baseline_version='0.82.0', guest_version='0.84.0', reference_version='0.82.0',
                           baseline_phase=True, client_phase=True, server_phase=True,
                           candidate_guest_version='0.84.0', server_migration=True,
                           server_p2p_payload=True, server_relay_payload=True,
                           server_before_version='0.82.0', server_after_version='0.84.0',
                           reference_before_version='0.82.0', reference_after_version='0.82.0',
                           reference_ip_preserved=True, reference_identity_preserved=True,
                           guest_identity_preserved=True)

    def test_staged_phases_are_independently_required_and_visible(self):
        self.staged()
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'success')
        self.assertTrue(passed)
        for label in ('Baseline (old guest / old server / old reference): PASS',
                      'Client-only (new guest / old server / old reference): PASS',
                      'Server-only (new guest / new server / old reference): PASS'):
            self.assertIn(label, text)
        for key in ('baseline_phase', 'client_phase', 'server_phase', 'server_migration',
                    'server_p2p_payload', 'server_relay_payload', 'reference_ip_preserved',
                    'reference_identity_preserved', 'guest_identity_preserved'):
            for value in (False, None):
                with self.subTest(key=key, value=value):
                    original = self.result.pop(key) if value is None else self.result[key]
                    if value is False:
                        self.result[key] = False
                    text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                      'x86_64', 'success', 'success')
                    self.assertFalse(passed)
                    if key in ('baseline_phase', 'client_phase', 'server_phase'):
                        label = {'baseline_phase': 'Baseline (old guest / old server / old reference)',
                                 'client_phase': 'Client-only (new guest / old server / old reference)',
                                 'server_phase': 'Server-only (new guest / new server / old reference)'}[key]
                        self.assertIn(f'- {label}: FAIL', text)
                    self.result[key] = original

    def test_baseline_stage_needs_own_p2p_and_exact_selected_build(self):
        self.staged()
        label = 'Baseline (old guest / old server / old reference): FAIL'
        for field in ('baseline_p2p_connection', 'baseline_p2p_payload'):
            with self.subTest(field=field):
                self.result[field] = False
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.assertIn(label, text)
                self.result[field] = True
        for target, field, wrong in (
                (self.selection, 'base_sha', 'd' * 40),
                (self.provenance, 'base_commit', 'd' * 40),
                (self.selection, 'base_release', '2'),
                (self.provenance, 'base_package_release', '2'),
                (self.selection, 'before_source', 'live_master'),
                (self.provenance, 'before_source', 'live_master'),
                (self.selection, 'live_master_sha', 'b' * 40),
                (self.provenance, 'live_master_sha', 'd' * 40)):
            with self.subTest(field=field, target='selection' if target is self.selection else 'provenance'):
                original = target[field]
                target[field] = wrong
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.assertIn(label, text)
                target[field] = original
        self.result['p2p_payload'] = False
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'success')
        self.assertFalse(passed)
        self.assertNotIn(label, text)  # Final-phase failure cannot stand in for baseline evidence.

    def test_stage_labels_reject_incomplete_evidence_even_when_phase_flags_are_true(self):
        self.staged()
        for field, wrong, label in (
                ('server_before_version', '0.84.0', 'Baseline (old guest / old server / old reference): FAIL'),
                ('baseline_enrolled', False, 'Baseline (old guest / old server / old reference): FAIL'),
                ('upgrade_p2p_payload', False, 'Client-only (new guest / old server / old reference): FAIL'),
                ('reference_ip_preserved', False, 'Server-only (new guest / new server / old reference): FAIL'),
                ('reference_identity_preserved', False, 'Server-only (new guest / new server / old reference): FAIL'),
                ('guest_identity_preserved', False, 'Server-only (new guest / new server / old reference): FAIL'),
                ('guest_version', '0.82.0', 'Server-only (new guest / new server / old reference): FAIL'),
                ('p2p_payload', False, 'Server-only (new guest / new server / old reference): FAIL')):
            with self.subTest(field=field):
                original = self.result[field]
                self.result[field] = wrong
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.assertIn(label, text)
                self.result[field] = original
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'failure', 'success')
        self.assertFalse(passed)
        self.assertIn('Server-only (new guest / new server / old reference): FAIL', text)

    def test_staged_versions_and_cleanup_fail_closed(self):
        self.staged()
        for key, wrong in (('server_before_version', '0.84.0'),
                           ('server_after_version', '0.82.0'),
                           ('reference_before_version', '0.84.0'),
                           ('reference_after_version', '0.84.0'),
                           ('reference_version', ''), ('candidate_guest_version', '0.82.0')):
            with self.subTest(key=key):
                original = self.result[key]
                self.result[key] = wrong
                _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                               'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.result[key] = original
        _, passed = report.render_arch(self.selection, self.provenance, self.result,
                                       'x86_64', 'success', 'failure')
        self.assertFalse(passed)

    def test_candidate_provenance_and_cleanup_gate_stage_labels(self):
        self.staged()
        baseline = 'Baseline (old guest / old server / old reference)'
        client = 'Client-only (new guest / old server / old reference)'
        server = 'Server-only (new guest / new server / old reference)'
        for field, wrong in (('netbird_package_release', '2'),
                             ('upgrade_apk_sha256', '4' * 64),
                             ('netbird_apk_sha256', '4' * 64)):
            with self.subTest(field=field):
                previous = self.provenance[field]
                self.provenance[field] = wrong
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'success')
                self.assertFalse(passed)
                self.assertIn(f'- {baseline}: PASS', text)
                self.assertIn(f'- {client}: FAIL', text)
                self.assertIn(f'- {server}: FAIL', text)
                self.provenance[field] = previous
        text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                          'x86_64', 'success', 'failure')
        self.assertFalse(passed)
        for stage in (baseline, client, server):
            self.assertIn(f'- {stage}: FAIL', text)
        self.assertIn('Cleanup: FAIL', text)
        self.assertIn('**Overall: FAIL**', text)

    def test_allowlisted_partial_server_failure_is_visible_without_guest_result(self):
        self.staged()
        for reason in ('client_phase_timeout', 'client_guest_failure', 'client_collector_exit',
                       'client_phase_invalid',
                       'reference_before_invalid', 'guest_identity_changed',
                       'server_transition_failed', 'reference_after_changed',
                       'reference_final_changed', 'resume_signal_failed'):
            with self.subTest(reason=reason):
                text, passed = report.render_arch(self.selection, self.provenance,
                    {'version_upgrade': True, 'server_migration': False, 'server_migration_reason': reason},
                    'x86_64', 'failure', 'success')
                self.assertFalse(passed)
                self.assertIn('Server migration failure: ' + reason, text)
                self.assertIn('Server-only (new guest / new server / old reference): FAIL', text)
        for unsafe in ('secret\nSETUP_KEY=x', {'leak': 'SETUP_KEY=x'}, ['SETUP_KEY=x']):
            text, passed = report.render_arch(self.selection, self.provenance,
                {'server_migration': False, 'server_migration_reason': unsafe},
                'x86_64', 'failure', 'success')
            self.assertFalse(passed)
            self.assertNotIn('SETUP_KEY', text)

    def test_migration_stage_is_rendered_only_for_valid_failed_reason_pair(self):
        for reason, stage, visible in (
                ('reference_after_changed', 'status-check', True),
                ('reference_after_changed', 'identity-compare', True),
                ('server_transition_failed', 'verify_health_api_invalid', True),
                ('reference_after_changed', 'verify_health_api_invalid', False),
                ('server_transition_failed', 'status-check', False),
                ('reference_before_invalid', 'status-check', False),
                ('reference_final_changed', 'identity-compare', False),
                ('cleanup_failed', 'status-check', False),
                ('reference_after_changed', 'SYNTHETIC_SECRET_DO_NOT_LOG', False),
        ):
            self.staged()
            result = {'version_upgrade': True, 'server_migration': False,
                      'server_migration_reason': reason, 'server_migration_stage': stage}
            with self.subTest(reason=reason, stage=stage):
                text, passed = report.render_arch(self.selection, self.provenance, result,
                                                  'x86_64', 'failure', 'success')
                self.assertFalse(passed)
                self.assertEqual('Server migration stage: ' + stage in text, visible)
                self.assertNotIn('SYNTHETIC_SECRET', text)
        self.staged()
        complete = dict(self.result, server_migration_stage='status-check',
                        server_migration_reason='reference_after_changed')
        text, passed = report.render_arch(self.selection, self.provenance, complete,
                                          'x86_64', 'success', 'success')
        self.assertTrue(passed)
        self.assertNotIn('Server migration stage:', text)

    def test_fresh_and_conffile_do_not_require_staged_fields(self):
        for mode in ('fresh_install', 'conffile_upgrade'):
            with self.subTest(mode=mode):
                self.selection['mode'] = mode
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'success')
                self.assertTrue(passed)
                self.assertNotIn('Server-only (', text)

    def test_cleanup_failure_never_displays_phase_or_transport_pass(self):
        self.staged()
        for mode in ('version_upgrade', 'fresh_install'):
            with self.subTest(mode=mode):
                self.selection['mode'] = mode
                text, passed = report.render_arch(self.selection, self.provenance, self.result,
                                                  'x86_64', 'success', 'failure')
                self.assertFalse(passed)
                self.assertIn('Cleanup: FAIL', text)
                self.assertNotIn(': PASS', text)
                self.assertIn('P2P connection: FAIL', text)
                self.assertIn('Relayed overlay payload: FAIL', text)

    def test_cannot_report_pass_when_runtime_or_cleanup_failed(self):
        text, verdict = report.render_arch(self.selection, self.provenance, self.result,
                                           'x86_64', 'success', 'failure')
        self.assertFalse(verdict)
        self.assertIn('Cleanup: FAIL', text)
        text, verdict = report.render_arch(self.selection, self.provenance, {},
                                           'x86_64', 'failure', 'success')
        self.assertFalse(verdict)
        self.assertIn('P2P connection: FAIL', text)

    def test_rejects_provenance_from_different_pr_commit(self):
        self.provenance['pr_commit'] = '1' * 40
        with self.assertRaisesRegex(ValueError, 'PR commit mismatch'):
            report.render_arch(self.selection, self.provenance, self.result,
                               'x86_64', 'success', 'success')


    def test_combined_report_requires_both_architectures_and_same_commit(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            destination = source / 'combined.md'
            for arch in ('x86_64', 'arm64'):
                (source / f'test-report-{arch}.md').write_text(f'## {arch}\nOverall: PASS\n')
                (source / f'test-report-{arch}.json').write_text(
                    '{"arch":"' + arch + '","passed":true,"pr_commit":"' + 'a' * 40 + '"}')
            report.aggregate((source, destination))
            self.assertIn('Both architectures: PASS', destination.read_text())
            (source / 'test-report-arm64.json').unlink()
            with self.assertRaises(SystemExit):
                report.aggregate((source, destination))
            self.assertIn('Both architectures: FAIL', destination.read_text())

    def test_combined_upgrade_rejects_mixed_mode_architectures(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            for arch, mode in (('x86_64', 'version_upgrade'), ('arm64', 'fresh_install')):
                (source / f'test-report-{arch}.md').write_text('Overall: PASS\n')
                (source / f'test-report-{arch}.json').write_text(
                    '{"arch":"' + arch + '","passed":true,"pr_commit":"' + 'a' * 40 +
                    '","mode":"' + mode + '"}')
            with self.assertRaises(SystemExit):
                report.aggregate((source, source / 'combined.md'))


    def test_failed_build_is_explained_in_combined_report(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)
            destination = source / 'combined.md'
            (source / 'build-result-x86_64.json').write_text(
                '{"arch":"x86_64","status":"failure","detail":"libubus20261028 (no such package)",'
                '"pr_number":30896,"pr_commit":"' + 'a' * 40 + '","base_branch":"master",'
                '"firmware_version":"r37901-2777161847","sdk":{"filename":"sdk.tar.zst",'
                '"sha256":"' + 'b' * 64 + '","url":"https://example.invalid/sdk"},'
                '"imagebuilder":{"filename":"ib.tar.zst","sha256":"' + 'c' * 64 + '",'
                '"url":"https://example.invalid/ib"},"guest_image":null}')
            with self.assertRaises(SystemExit):
                report.aggregate((source, destination))
            text = destination.read_text()
            for detail in ('libubus20261028 (no such package)', 'PR #30896', 'a' * 40,
                           'sdk.tar.zst', 'b' * 64, 'ib.tar.zst', 'c' * 64, 'image: not built'):
                self.assertIn(detail, text)


if __name__ == '__main__':
    unittest.main()
