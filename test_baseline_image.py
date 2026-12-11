#!/usr/bin/env python3
"""Behavioral regression gates for the APK actually baked by ImageBuilder."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class ImageManifestTests(unittest.TestCase):
    def check_manifest(self, manifest, version='0.82.0', release='1'):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'image_manifest'
            path.write_text(manifest)
            return subprocess.run([sys.executable, str(ROOT / 'verify-image-manifest.py'),
                                   str(path), version, release], capture_output=True, text=True)

    def test_exact_installed_netbird_is_accepted(self):
        result = self.check_manifest('base-files - 1-r1\nnetbird - 0.82.0-r1\nwget - 1.0-r2\n')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_netbird_is_rejected(self):
        self.assertNotEqual(self.check_manifest('base-files - 1-r1\n').returncode, 0)

    def test_newer_official_netbird_is_rejected(self):
        result = self.check_manifest('base-files - 1-r1\nnetbird - 0.84.0-r1\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('image manifest', result.stderr)

    def test_wrong_release_is_rejected(self):
        self.assertNotEqual(self.check_manifest('netbird - 0.82.0-r2\n').returncode, 0)

    def test_duplicate_netbird_is_rejected_even_when_one_matches(self):
        result = self.check_manifest('netbird - 0.82.0-r1\nnetbird - 0.84.0-r1\n')
        self.assertNotEqual(result.returncode, 0)

    def test_absent_manifest_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable, str(ROOT / 'verify-image-manifest.py'),
                                     str(Path(directory) / 'missing'), '0.82.0', '1'],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)


class ImageBuildWiringTests(unittest.TestCase):
    def make_arguments(self, version_upgrade, base_packages_ref, inherited='netbird=0.84.0-r1'):
        # Execute the real ImageBuilder invocation with a fake make boundary. This
        # does not replace the package selection under test or perform a build.
        text = (ROOT / 'build-image.sh').read_text()
        invocation = text[text.index('# Select the package built above,'):].split('python3 "$root/verify-image-manifest.py"', 1)[0]
        shell = ("set -euo pipefail\n"
                 "make() { printf '%s\\n' \"$@\"; }\n"
                 "ib=/fixture/imagebuilder\nroot=/fixture/overlay\n"
                 "pkg_version=0.85.0\npkg_release=2\n"
                 "base_version=0.82.0\nbase_release=1\n"
                 "image_packages=" + repr(inherited) + "\n" + invocation)
        env = dict(os.environ, version_upgrade=str(version_upgrade).lower(),
                   base_packages_ref=base_packages_ref)
        return subprocess.run(['bash', '-c', shell], env=env, capture_output=True, text=True)

    def test_fresh_image_pins_candidate_not_inherited_packages(self):
        result = self.make_arguments(False, '')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PACKAGES=netbird=0.85.0-r2 wget ', result.stdout)
        self.assertNotIn('0.84.0-r1', result.stdout)
        self.assertNotIn('jsonfilter', result.stdout)

    def test_conffile_image_pins_baseline(self):
        result = self.make_arguments(False, 'a' * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PACKAGES=netbird=0.82.0-r1 wget ', result.stdout)
        self.assertIn('ROOTFS_PARTSIZE=256', result.stdout)
        self.assertNotIn('jsonfilter', result.stdout)

    def test_version_upgrade_image_pins_baseline(self):
        result = self.make_arguments(True, '')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PACKAGES=netbird=0.82.0-r1 wget ', result.stdout)
        self.assertIn('ROOTFS_PARTSIZE=512', result.stdout)
        self.assertIn(' jsonfilter', result.stdout)

    def test_image_build_refuses_wrong_manifest_before_copy(self):
        script = (ROOT / 'build-image.sh').read_text()
        gate = script[script.index('make -C "$ib" "${image_args[@]}"'):script.index('image=$(find')]
        with tempfile.TemporaryDirectory() as directory:
            ib = Path(directory) / 'ib'
            (ib / 'tmp').mkdir(parents=True)
            (ib / 'tmp/image_manifest').write_text('netbird - 0.84.0-r1\n')
            shell = ('set -euo pipefail\n'
                     f'ib={str(ib)!r}\nroot={str(ROOT)!r}\n'
                     'image_version=0.82.0\nimage_release=1\nimage_args=(image)\n'
                     'make() { :; }\n' + gate + 'printf "GATE-PASSED\\n"\n')
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('GATE-PASSED', result.stdout)
            self.assertIn('image manifest', result.stderr)
            (ib / 'tmp/image_manifest').write_text('netbird - 0.82.0-r1\n')
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('GATE-PASSED', result.stdout)


if __name__ == '__main__':
    unittest.main()
