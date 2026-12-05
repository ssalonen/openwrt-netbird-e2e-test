#!/usr/bin/env python3
import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE = Path(__file__).with_name('provenance.py')
spec = importlib.util.spec_from_file_location('provenance', MODULE)
provenance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(provenance)


class ProvenanceTests(unittest.TestCase):
    def test_records_exact_verified_tools_and_image(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'version.buildinfo').write_text('r37901-2777161847\n')
            (root / 'netbird-version').write_text('0.82.0\n')
            (root / 'sdk.metadata').write_text('openwrt-sdk-x86-64.Linux-x86_64.tar.zst ' + 'a' * 64 + '\n')
            (root / 'imagebuilder.metadata').write_text('openwrt-imagebuilder-x86-64.Linux-x86_64.tar.zst ' + 'b' * 64 + '\n')
            (root / 'netbird.apk.sha256').write_text('c' * 64 + '  /private/sdk/netbird.apk\n')
            (root / 'guest.img.gz').write_bytes(b'image bytes')
            result = provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                       'snapshot', 'x86_64', 'a' * 40, 30896,
                                       lambda short: '2777161847' + 'd' * 30)
            self.assertEqual(result['firmware_commit'], '2777161847' + 'd' * 30)
            self.assertEqual(result['sdk']['sha256'], 'a' * 64)
            self.assertEqual(result['imagebuilder']['sha256'], 'b' * 64)
            self.assertEqual(result['guest_image']['sha256'], provenance.digest(root / 'guest.img.gz'))
            self.assertEqual(result['pr_commit'], 'a' * 40)
            self.assertEqual(result['netbird_package_version'], '0.82.0')

    def test_rejects_mismatched_firmware_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'version.buildinfo').write_text('r37901-2777161847\n')
            for kind in ('sdk', 'imagebuilder'):
                (root / f'{kind}.metadata').write_text('a.tar.zst ' + 'a' * 64 + '\n')
            (root / 'netbird.apk.sha256').write_text('c' * 64 + '  apk\n')
            (root / 'guest.img.gz').write_bytes(b'image bytes')
            with self.assertRaisesRegex(ValueError, 'firmware commit'):
                provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                  'snapshot', 'x86_64', 'a' * 40, 30896, lambda short: 'b' * 40)


    def test_git_patch_header_expands_snapshot_commit_without_api_token(self):
        line = b'From 899e928421cf1f6c729db32fc10816720cc98f16 Mon Sep 17 00:00:00 2001\n'
        self.assertEqual(provenance.parse_patch_header('899e928421', line),
                         '899e928421cf1f6c729db32fc10816720cc98f16')

    def test_git_patch_header_rejects_other_or_malformed_commit(self):
        with self.assertRaisesRegex(ValueError, 'firmware commit'):
            provenance.parse_patch_header('2777161847',
                b'From 899e928421cf1f6c729db32fc10816720cc98f16 Mon Sep 17 00:00:00 2001\n')
        with self.assertRaisesRegex(ValueError, 'firmware commit'):
            provenance.parse_patch_header('899e928421', b'<html>login required</html>\n')

    def test_upgrade_provenance_attests_base_candidate_and_apk_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'version.buildinfo').write_text('r37901-2777161847\n')
            (root / 'netbird-version').write_text('0.84.0\n')
            (root / 'netbird-release').write_text('1\n')
            (root / 'baseline-version').write_text('0.82.0\n')
            (root / 'baseline-release').write_text('1\n')
            for kind in ('sdk', 'imagebuilder'):
                (root / f'{kind}.metadata').write_text('a.tar.zst ' + 'a' * 64 + '\n')
            baseline = root / 'netbird-0.82.0-r1.apk'
            candidate = root / 'upgrade-netbird.apk'
            baseline.write_bytes(b'baseline')
            candidate.write_bytes(b'candidate')
            baked = root / 'imagebuilder-signed.apk'
            baked.write_bytes(b'signed-baseline')
            (root / 'baked-baseline-apk.path').write_text(str(baked) + '\n')
            (root / 'baseline-netbird.apk.sha256').write_text(provenance.digest(baseline) + '  ' + str(baseline) + '\n')
            (root / 'netbird.apk.sha256').write_text(provenance.digest(candidate) + '  ' + str(candidate) + '\n')
            (root / 'guest.img.gz').write_bytes(b'image')
            result = provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                       'snapshot', 'x86_64', 'a' * 40, 31525,
                                       lambda short: '2777161847' + 'd' * 30,
                                       base_commit='b' * 40, before_source='explicit',
                                       live_master_sha='c' * 40)
            self.assertEqual(result['base_commit'], 'b' * 40)
            self.assertEqual(result['before_source'], 'explicit')
            self.assertEqual(result['live_master_sha'], 'c' * 40)
            self.assertEqual(result['base_package_version'], '0.82.0')
            self.assertEqual(result['netbird_package_release'], '1')
            self.assertEqual(result['upgrade_apk_sha256'], provenance.digest(root / 'upgrade-netbird.apk'))
            self.assertEqual(result['baseline_apk_sha256'], provenance.digest(baseline))
            self.assertEqual(result['baked_baseline_apk_sha256'], provenance.digest(baked))
            self.assertEqual(result['netbird_apk_sha256'], provenance.digest(candidate))
            baseline.write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'baseline APK checksum'):
                provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                  'snapshot', 'x86_64', 'a' * 40, 31525,
                                  lambda short: '2777161847' + 'd' * 30, base_commit='b' * 40)
            baseline.write_bytes(b'baseline')
            candidate.write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'candidate APK checksum'):
                provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                  'snapshot', 'x86_64', 'a' * 40, 31525,
                                  lambda short: '2777161847' + 'd' * 30, base_commit='b' * 40)
            candidate.write_bytes(b'candidate')
            baked.unlink()
            with self.assertRaises((ValueError, FileNotFoundError)):
                provenance.record(root, root, 'https://downloads.openwrt.org/snapshots/targets/x86/64',
                                  'snapshot', 'x86_64', 'a' * 40, 31525,
                                  lambda short: '2777161847' + 'd' * 30, base_commit='b' * 40)

if __name__ == '__main__':
    unittest.main()
