#!/usr/bin/env python3
"""Behavioral regression gates for the APK actually baked by ImageBuilder."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent


class ImageInventoryTests(unittest.TestCase):
    def check_inventory(self, db, version='0.82.0', release='1', python=True,
                        bytecode_only=False, missing_module=None):
        with tempfile.TemporaryDirectory() as directory:
            ib = Path(directory) / 'imagebuilder'
            root = ib / 'build_dir/target-test/root-x86'
            path = root / 'lib/apk/db/installed'
            path.parent.mkdir(parents=True)
            if db is not None:
                path.write_text(db)
            if python and db is not None:
                path.write_text((db or '') + '\nP:python3-light\nV:3.13.1-r1\n\nP:python3-base\nV:3.13.1-r1\n')
                binary = root / 'usr/bin/python3'
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b'ELF fixture')
                library = root / 'usr/lib/python3.13'
                library.mkdir(parents=True)
                packages = ('json', 'pathlib', 're')
                for name in (*packages, 'subprocess', 'dataclasses', 'enum', 'typing', 'stat'):
                    if name == missing_module:
                        continue
                    if bytecode_only and name in packages:
                        entry = library / name / '__init__.pyc'
                        entry.parent.mkdir()
                    else:
                        entry = library / (name + ('.pyc' if bytecode_only else '.py'))
                    entry.write_bytes(b'bytecode fixture' if bytecode_only else b'# fixture\n')
            return subprocess.run([sys.executable, str(ROOT / 'verify-image-inventory.py'),
                                   str(ib), str(root), version, release], capture_output=True, text=True)

    def test_exact_installed_netbird_is_accepted_without_snapshot_manifest(self):
        result = self.check_inventory('P:base-files\nV:1-r1\n\nP:netbird\nV:0.82.0-r1\n\nP:wget\nV:1-r2\n')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bytecode_only_installed_modules_are_accepted(self):
        result = self.check_inventory('P:netbird\nV:0.82.0-r1\n', bytecode_only=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bytecode_only_root_missing_required_module_is_rejected(self):
        result = self.check_inventory('P:netbird\nV:0.82.0-r1\n',
                                      bytecode_only=True, missing_module='json')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('installed interpreter module unavailable: json', result.stderr)

    def test_missing_python_install_is_rejected(self):
        self.assertNotEqual(self.check_inventory('P:netbird\nV:0.82.0-r1\n', python=False).returncode, 0)

    def test_missing_interpreter_or_required_module_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ib = Path(directory) / 'ib'
            root = ib / 'build_dir/root'
            db = root / 'lib/apk/db/installed'
            db.parent.mkdir(parents=True)
            db.write_text('P:netbird\nV:0.82.0-r1\n\nP:python3-light\nV:3.13.1-r1\n\nP:python3-base\nV:3.13.1-r1\n')
            result = subprocess.run([sys.executable, str(ROOT / 'verify-image-inventory.py'), str(ib), str(root), '0.82.0', '1'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('interpreter', result.stderr)

    def test_missing_netbird_is_rejected(self):
        self.assertNotEqual(self.check_inventory('P:base-files\nV:1-r1\n').returncode, 0)

    def test_newer_official_netbird_is_rejected(self):
        result = self.check_inventory('P:netbird\nV:0.84.0-r1\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('installed inventory', result.stderr)

    def test_wrong_release_is_rejected(self):
        self.assertNotEqual(self.check_inventory('P:netbird\nV:0.82.0-r2\n').returncode, 0)

    def test_duplicate_netbird_is_rejected_even_when_one_matches(self):
        result = self.check_inventory('P:netbird\nV:0.82.0-r1\n\nP:netbird\nV:0.84.0-r1\n')
        self.assertNotEqual(result.returncode, 0)

    def test_missing_installed_db_fails_even_if_snapshot_manifest_exists(self):
        self.assertNotEqual(self.check_inventory(None).returncode, 0)

    def test_inventory_path_outside_imagebuilder_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ib = Path(directory) / 'ib'
            ib.mkdir()
            outside = Path(directory) / 'other'
            outside.mkdir()
            result = subprocess.run([sys.executable, str(ROOT / 'verify-image-inventory.py'),
                                     str(ib), str(outside), '0.82.0', '1'],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)


class ImageBuildWiringTests(unittest.TestCase):
    def make_arguments(self, version_upgrade, base_packages_ref, release='snapshot', inherited='netbird=0.84.0-r1'):
        # Execute the real ImageBuilder invocation with a fake make boundary. This
        # does not replace the package selection under test or perform a build.
        text = (ROOT / 'build-image.sh').read_text()
        invocation = (text[text.index('# Select the package built above,'):]
                      .split('make -C "$ib" "${image_args[@]}"', 1)[0]
                      + 'make -C "$ib" "${image_args[@]}"\n')
        shell = ("set -euo pipefail\n"
                 "make() { printf '%s\\n' \"$@\"; }\n"
                 "ib=/fixture/imagebuilder\nroot=/fixture/overlay\n"
                 "pkg_version=0.85.0\npkg_release=2\n"
                 "base_version=0.82.0\nbase_release=1\n"
                 "image_packages=" + repr(inherited) + "\n" + invocation)
        env = dict(os.environ, version_upgrade=str(version_upgrade).lower(),
                   base_packages_ref=base_packages_ref, release=release)
        return subprocess.run(['bash', '-c', shell], env=env, capture_output=True, text=True)

    def test_fresh_image_pins_candidate_not_inherited_packages(self):
        result = self.make_arguments(False, '')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('PACKAGES=netbird=0.85.0-r2 wget ', result.stdout)
        self.assertIn(' python3-light', result.stdout)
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

    def test_stable_fresh_and_conffile_avoid_version_leaking_formatter(self):
        # The 25.12 formatter does not reset pkg_ver after a pinned token.
        stable_formatter = '''define FormatPackages
$(strip $(foreach pkg,$(strip $(subst ",,$(1))),
  $(eval pkg_name:=$(firstword $(subst =, ,$(pkg))))
  $(if $(findstring =,$(pkg)),$(eval pkg_ver:==$(lastword $(subst =, ,$(pkg)))))
  $(pkg_name)$(call GetABISuffix,$(pkg_name))$(pkg_ver)
))
endef
PACKAGES := $(call FormatPackages,$(USER_PACKAGES))
all:;@printf '%s\\n' '$(PACKAGES)'
'''
        unsafe = subprocess.run(['make', '-s', '-f', '-', 'USER_PACKAGES=netbird=0.82.0-r1 wget'],
                                input=stable_formatter, capture_output=True, text=True)
        self.assertEqual(unsafe.returncode, 0, unsafe.stderr)
        self.assertIn('wget=0.82.0-r1', unsafe.stdout)
        for upgrade, base in ((False, ''), (False, 'a' * 40)):
            with self.subTest(upgrade=upgrade, base=base):
                result = self.make_arguments(upgrade, base, release='25.12.1')
                self.assertEqual(result.returncode, 0, result.stderr)
                packages = next(line.removeprefix('PACKAGES=') for line in result.stdout.splitlines()
                                if line.startswith('PACKAGES='))
                self.assertTrue(packages.startswith('netbird wget '), packages)
                self.assertNotIn('=', packages)
                formatted = subprocess.run(['make', '-s', '-f', '-', f'USER_PACKAGES={packages}'],
                                           input=stable_formatter, capture_output=True, text=True)
                self.assertEqual(formatted.returncode, 0, formatted.stderr)
                self.assertIn('netbird wget ', formatted.stdout)
                self.assertNotIn('wget=', formatted.stdout)

    def test_image_build_refuses_wrong_inventory_before_copy(self):
        script = (ROOT / 'build-image.sh').read_text()
        gate = script[script.index('make -C "$ib" "${image_args[@]}"'):script.index('image=$(find')]
        with tempfile.TemporaryDirectory() as directory:
            ib = Path(directory) / 'ib'
            db = ib / 'build_dir/target-test/root-x86/lib/apk/db/installed'
            db.parent.mkdir(parents=True)
            # A minimal real Makefile supplies ImageBuilder's TARGET_DIR;
            # exercise the actual GNU make --eval query, not a fake response.
            (ib / 'Makefile').write_text(f'TARGET_DIR := {db.parents[3]}\nimage:\n\t@:\n')
            shell = ('set -euo pipefail\n'
                     f'ib={str(ib)!r}\nroot={str(ROOT)!r}\n'
                     'image_version=0.82.0\nimage_release=1\nimage_args=(image)\n'
                     + gate + 'printf "GATE-PASSED\\n"\n')
            db.write_text('P:netbird\nV:0.84.0-r1\n')
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('GATE-PASSED', result.stdout)
            self.assertIn('installed inventory', result.stderr)
            db.unlink()
            (ib / 'tmp').mkdir()
            (ib / 'tmp/image_manifest').write_text('netbird - 0.82.0-r1\n')
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn('GATE-PASSED', result.stdout)
            db.write_text('P:netbird\nV:0.82.0-r1\n\nP:python3-light\nV:3.13.1-r1\n\nP:python3-base\nV:3.13.1-r1\n')
            binary = db.parents[3] / 'usr/bin/python3'
            binary.parent.mkdir(parents=True)
            binary.write_bytes(b'ELF fixture')
            library = db.parents[3] / 'usr/lib/python3.13'
            library.mkdir(parents=True)
            for name in ('json', 'pathlib', 're', 'subprocess', 'dataclasses', 'enum', 'typing', 'stat'):
                (library / (name + '.py')).write_text('# fixture\n')
            result = subprocess.run(['bash', '-c', shell], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('GATE-PASSED', result.stdout)


if __name__ == '__main__':
    unittest.main()
