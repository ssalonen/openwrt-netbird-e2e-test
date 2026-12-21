"""Synthetic, private-data-safe tests of guest-only proof primitives."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import guest_checks
from guest_checks import (
    GuestFailure,
    StateSnapshot,
    installed_package,
)

SECRET = 'SyntheticPrivateKeyNeverShow1234='


def assert_failure(case, action):
    with case.assertRaises(GuestFailure) as caught:
        action()
    case.assertRegex(str(caught.exception), r'^[a-z][a-z0-9_-]+$')
    case.assertNotIn(SECRET, str(caught.exception))
    case.assertNotIn('100.99.1', str(caught.exception))


class GuestChecksTests(unittest.TestCase):
    failure = assert_failure

    def test_active_guest_contract_has_only_fixed_failures_and_no_text_parser(self):
        for name in ('parse_versions', 'target_state', 'target_idle', 'target_transport',
                     'ParserRejection', 'OutsideSection', 'SSHRejection', 'SSHLineClass',
                     'OutsideFieldLabel', 'outside_field_label', 'ssh_transition_line_class'):
            with self.subTest(name=name):
                self.assertFalse(hasattr(guest_checks, name))
        for code in ('status-versions-invalid', 'status-transport-invalid',
                     'package-invalid', 'state-invalid', 'payload-invalid'):
            with self.subTest(code=code):
                failure = GuestFailure(code)
                self.assertEqual(failure.code, code)
                self.assertEqual(str(failure), code)
                self.assertIsNone(failure.__context__)
                self.assertNotIn(SECRET, repr(failure))
        with self.assertRaises(ValueError):
            GuestFailure(SECRET)

    def test_apk_inventory_requires_one_exact_name_version_release(self):
        db = 'P:netbird\nV:0.82.0-r1\nA:x86_64\n\nP:other\nV:1-r1\n'
        self.assertEqual(installed_package(db, 'netbird'), ('0.82.0', '1'))
        self.assertNotEqual(installed_package(db.replace('r1', 'r2', 1), 'netbird'),
                            ('0.82.0', '1'))
        for malformed in (db.replace('P:netbird', 'P:netbird-extra'),
                          db + '\nP:netbird\nV:0.82.0-r1\n',
                          db.replace('V:0.82.0-r1', 'V:0.82.0-r1\nV:0.84.0-r1'),
                          db.replace('V:0.82.0-r1', 'V:release-0.82.0-r1')):
            with self.subTest(malformed=malformed):
                self.failure(lambda: installed_package(malformed + SECRET, 'netbird'))
        self.failure(lambda: installed_package(db + SECRET, 'missing'))


class StateTests(unittest.TestCase):
    failure = assert_failure
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = {'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'http', 'Host': '192.0.2.1'}}
        self.save()

    def save(self):
        (self.root / 'default.json').write_text(json.dumps(self.config))

    def test_rewrite_preserves_private_identity_and_url_but_key_change_fails(self):
        snapshot = StateSnapshot.capture(self.root)
        self.config['ExtraMigrationField'] = True
        self.save()
        snapshot.verify(self.root, migrated=False)
        self.config['PrivateKey'] = 'ChangedSecretNeverShow5678='
        self.save()
        self.failure(lambda: snapshot.verify(self.root, migrated=False))

    def test_migrated_directory_must_persist_by_inode(self):
        snapshot = StateSnapshot.capture(self.root)
        snapshot.verify(self.root, migrated=False)
        self.failure(lambda: snapshot.verify(self.root, migrated=True))
        (self.root / 'profiles.v1').mkdir()
        snapshot.verify(self.root, migrated=True)
        old = self.root / 'profiles.old'
        (self.root / 'profiles.v1').rename(old)
        (self.root / 'profiles.v1').mkdir()
        self.failure(lambda: snapshot.verify(self.root, migrated=True))

    def test_existing_directory_and_stored_json_must_remain_valid(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        (profiles / 'other.json').write_text('{"a": 1}')
        snapshot = StateSnapshot.capture(self.root)
        snapshot.verify(self.root, migrated=True)
        (profiles / 'other.json').write_text('{bad ' + SECRET)
        self.failure(lambda: snapshot.verify(self.root, migrated=True))
        (profiles / 'other.json').write_text('{}')
        profiles.rename(self.root / 'old-profiles')
        profiles.mkdir()
        self.failure(lambda: snapshot.verify(self.root, migrated=True))

    def test_malformed_and_symlinked_state_never_leaks(self):
        for bad in ({'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'ftp', 'Host': 'x'}},
                    {'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'https', 'Host': ''}},
                    {'PrivateKey': 'bad ' + SECRET, 'ManagementURL': {'Scheme': 'https', 'Host': 'x'}}):
            self.save()
            (self.root / 'default.json').write_text(json.dumps(bad))
            self.failure(lambda: StateSnapshot.capture(self.root))
        self.save()
        (self.root / 'default.json').rename(self.root / 'original')
        (self.root / 'default.json').symlink_to(self.root / 'original')
        self.failure(lambda: StateSnapshot.capture(self.root))

    def test_profile_symlink_and_invalid_migration_marker_fail(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        (profiles / '.migrated').write_text('{invalid ' + SECRET)
        with self.assertRaises(GuestFailure) as caught:
            StateSnapshot.capture(self.root)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(SECRET, str(caught.exception))
        (profiles / '.migrated').write_text('{}')
        (profiles / 'extra.json').symlink_to(profiles / '.migrated')
        self.failure(lambda: StateSnapshot.capture(self.root))
        (profiles / 'extra.json').unlink()
        profiles.rename(self.root / 'actual-profiles')
        profiles.symlink_to(self.root / 'actual-profiles', target_is_directory=True)
        self.failure(lambda: StateSnapshot.capture(self.root))

    def test_duplicate_private_json_keys_are_rejected(self):
        for bad in ('{"PrivateKey":"wrong", "PrivateKey":"' + SECRET + '",'
                    '"ManagementURL":{"Scheme":"http","Host":"x"}}',
                    '{"PrivateKey":"' + SECRET + '","ManagementURL":{"Scheme":"ftp",'
                    '"Scheme":"http","Host":"x"}}',
                    '{"PrivateKey":"' + SECRET + '","ManagementURL":{"Scheme":"http",'
                    '"Host":"bad","Host":"x"}}'):
            (self.root / 'default.json').write_text(bad)
            self.failure(lambda: StateSnapshot.capture(self.root))

    def test_state_root_and_ancestor_symlinks_are_rejected(self):
        link = self.root.parent / (self.root.name + '-link')
        link.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(link.unlink)
        self.failure(lambda: StateSnapshot.capture(link))
        ancestor = self.root / 'ancestor'
        ancestor.mkdir()
        (ancestor / 'state').mkdir()
        (ancestor / 'state' / 'default.json').write_text(json.dumps(self.config))
        link2 = self.root / 'ancestor-link'
        link2.symlink_to(ancestor, target_is_directory=True)
        self.failure(lambda: StateSnapshot.capture(link2 / 'state'))

    def test_state_errors_have_no_private_exception_context(self):
        self.config.pop('PrivateKey')
        self.save()
        with self.assertRaises(GuestFailure) as caught:
            StateSnapshot.capture(self.root)
        self.assertIsNone(caught.exception.__context__)

    def test_private_checkpoint_survives_new_process_and_migration(self):
        checkpoint = self.root / 'checkpoint'
        snapshot = StateSnapshot.capture(self.root)
        snapshot.save(checkpoint)
        self.assertEqual(checkpoint.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(SECRET, checkpoint.read_text())
        subprocess.run([sys.executable, '-c',
                        'from pathlib import Path; from guest_checks import StateSnapshot; '
                        'StateSnapshot.load(Path(__import__("sys").argv[1])).verify('
                        'Path(__import__("sys").argv[2]), migrated=False)',
                        str(checkpoint), str(self.root)], check=True)
        (self.root / 'profiles.v1').mkdir()
        loaded = StateSnapshot.load(checkpoint)
        loaded.verify(self.root, migrated=True)
        loaded.save(checkpoint)
        replaced = self.root / 'profiles.old'
        (self.root / 'profiles.v1').rename(replaced)
        (self.root / 'profiles.v1').mkdir()
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=True))

    def test_checkpoint_rejects_malformed_duplicate_symlink_and_tamper(self):
        checkpoint = self.root / 'checkpoint'
        StateSnapshot.capture(self.root).save(checkpoint)
        valid = checkpoint.read_text()
        for bad in (valid + valid, valid.replace('v1', 'v2', 1),
                    valid.replace('absent', 'nonsense', 1), valid.replace('a', 'Z', 1),
                    valid + SECRET):
            with self.subTest(bad=bad):
                checkpoint.write_text(bad)
                self.failure(lambda: StateSnapshot.load(checkpoint))
        checkpoint.write_text(valid)
        digest = valid.splitlines()[1].split(' ')[0]
        changed = ('0' if digest[0] != '0' else '1') + digest[1:]
        checkpoint.write_text(valid.replace(digest, changed, 1))
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=False))
        checkpoint.write_text(valid)
        checkpoint.chmod(0o644)
        self.failure(lambda: StateSnapshot.load(checkpoint))
        checkpoint.chmod(0o600)
        original = self.root / 'original'
        checkpoint.rename(original)
        checkpoint.symlink_to(original)
        self.failure(lambda: StateSnapshot.load(checkpoint))
        self.failure(lambda: StateSnapshot.capture(self.root).save(checkpoint))

    def test_checkpoint_parent_symlink_and_existing_profile_inode(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        checkpoint = self.root / 'checkpoint'
        StateSnapshot.capture(self.root).save(checkpoint)
        StateSnapshot.load(checkpoint).verify(self.root, migrated=True)
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.failure(lambda: StateSnapshot.load(alias / 'checkpoint'))
        self.failure(lambda: StateSnapshot.capture(self.root).save(alias / 'checkpoint'))
        profiles.rename(self.root / 'old-profiles')
        profiles.mkdir()
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=True))


if __name__ == '__main__':
    unittest.main()
