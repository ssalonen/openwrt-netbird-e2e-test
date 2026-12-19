#!/usr/bin/env python3
import unittest
from pathlib import Path

BUILD = Path(__file__).with_name('build-image.sh')
WORKFLOW = Path(__file__).parent / '.github/workflows/e2e.yml'


class BuildMatrixTests(unittest.TestCase):
    def test_pr_head_is_explicitly_fetched_and_checked(self):
        build = BUILD.read_text()
        self.assertIn('refs/pull/$pr_number/head', build)
        self.assertIn('FETCH_HEAD', build)
        self.assertIn('PR head changed', build)

    def test_release_and_snapshot_choose_distinct_downloads(self):
        build = BUILD.read_text()
        self.assertIn('OPENWRT_RELEASE', build)
        self.assertIn('snapshots/targets/', build)
        self.assertIn('releases/$release/targets/', build)
        self.assertIn('version.buildinfo', build)

    def test_workflow_asks_for_pr_number_not_sha(self):
        workflow = WORKFLOW.read_text()
        self.assertIn('pr_number:', workflow)
        self.assertIn('resolve-pr.py', workflow)
        self.assertNotIn('packages_ref:', workflow)


    def test_optional_before_commit_is_prepare_only_and_requires_version_mode(self):
        workflow = WORKFLOW.read_text()
        self.assertIn('before_packages_commit:', workflow)
        self.assertIn('BEFORE_PACKAGES_COMMIT: ${{ inputs.before_packages_commit }}', workflow)
        build = workflow.split('  build-image:', 1)[1].split('  e2e:', 1)[0]
        self.assertNotIn('BEFORE_PACKAGES_COMMIT:', build)
        self.assertIn('before_packages_commit requires version_upgrade', workflow)
        self.assertIn('before_source: ${{ steps.pr.outputs.before_source }}', workflow)
        self.assertIn('BASELINE_SOURCE: ${{ needs.prepare.outputs.before_source }}', build)
        self.assertIn('LIVE_MASTER_REF: ${{ needs.prepare.outputs.live_master_sha }}', build)

    def test_github_runner_preflight_checks_both_architectures(self):
        workflow = (BUILD.parent / '.github/workflows/runner-preflight.yml').read_text()
        self.assertIn('runner: ubuntu-24.04', workflow)
        self.assertIn('runner: ubuntu-24.04-arm', workflow)
        self.assertNotIn('avrea-ubuntu', workflow)
        self.assertIn('df -h', workflow)
        self.assertIn('/dev/net/tun', workflow)


    def test_e2e_uses_github_hosted_runners(self):
        workflow = WORKFLOW.read_text()
        self.assertIn('runs-on: ubuntu-24.04', workflow)
        self.assertIn('runner: ubuntu-24.04-arm', workflow)
        self.assertNotIn('avrea-ubuntu', workflow)
        self.assertIn('Resolve and validate NetBird PR', workflow)
        self.assertIn('Human-readable E2E report', workflow)
        self.assertIn('test -c /dev/net/tun', workflow)
        self.assertNotIn('test -c /dev/kvm && test -c /dev/net/tun', workflow)

    def test_untrusted_pr_build_receives_no_github_token(self):
        workflow = WORKFLOW.read_text()
        build = workflow.split('  build-image:', 1)[1].split('  e2e:', 1)[0]
        self.assertNotIn('GITHUB_TOKEN:', build)
        self.assertIn('persist-credentials: false', build)


    def test_build_accepts_discovered_stable_version_not_one_fixed_patch(self):
        build = BUILD.read_text()
        self.assertNotIn('"$release" == 25.12.1', build)
        self.assertIn('OPENWRT_RELEASE', build)
        self.assertIn('snapshot', build)


    def test_build_logs_are_quiet_and_raw_log_is_downloadable_on_failure(self):
        workflow = WORKFLOW.read_text()
        build = workflow.split('  build-image:', 1)[1].split('  e2e:', 1)[0]
        self.assertIn('> "$RUNNER_TEMP/build.log" 2>&1', build)
        self.assertIn('name: build-log-${{ matrix.arch }}', build)
        self.assertIn('if: failure()', build)
        self.assertNotIn('| tee "$RUNNER_TEMP/build.log"', build)


    def test_build_uses_version_from_pr_not_fixed_0814(self):
        build = BUILD.read_text()
        self.assertNotIn("grep -Fx 'PKG_VERSION:=0.81.4'", build)
        self.assertNotIn("netbird-0.81.4-r1.apk", build)
        self.assertIn('netbird-version', build)


    def test_fresh_and_conffile_fixture_ignore_inherited_baseline(self):
        import tempfile
        from unittest.mock import patch
        from host_runtime import RunConfig, RunMode
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'image.gz'
            image.write_bytes(b'guest')
            apk = Path(tmp) / 'candidate.apk'
            apk.write_bytes(b'candidate')
            with patch('host_runtime.platform.machine', return_value='x86_64'), \
                 patch('host_runtime.os.geteuid', return_value=0):
                env = {'NETBIRD_TEST_VERSION': '0.84.0', 'BASELINE_VERSION': '0.82.0',
                       'RUNNER_TEMP': tmp, 'GITHUB_RUN_ID': '123456'}
                fresh = RunConfig.from_env('x86_64', image, env)
                conffile = RunConfig.from_env('x86_64', image, env | {'CONFFILE_UPGRADE_APK': str(apk)})
            self.assertEqual((fresh.mode, fresh.fixture_version), (RunMode.FRESH, '0.84.0'))
            self.assertEqual((conffile.mode, conffile.fixture_version), (RunMode.CONFFILE, '0.84.0'))

    def test_version_mode_is_exclusive_and_pinned_to_live_master(self):
        workflow = WORKFLOW.read_text()
        build = BUILD.read_text()
        self.assertIn('version_upgrade:', workflow)
        self.assertIn('inputs.version_upgrade && inputs.conffile_upgrade', workflow)
        self.assertIn('VERSION_UPGRADE: ${{ inputs.version_upgrade }}', workflow)
        self.assertIn('base_version:', workflow)
        self.assertIn('VERSION_UPGRADE_APK:', workflow)
        self.assertIn('VERSION_UPGRADE', build)
        self.assertIn('BASE_PACKAGE_VERSION', build)
        self.assertIn('ROOTFS_PARTSIZE=512', build)
        self.assertIn('PR head changed since resolution', build)

    def test_upgrade_build_never_receives_github_token(self):
        workflow = WORKFLOW.read_text().split('  build-image:', 1)[1].split('  e2e:', 1)[0]
        self.assertNotIn('GITHUB_TOKEN:', workflow)
        self.assertIn('persist-credentials: false', workflow)

    def test_jsonfilter_is_added_only_for_version_state_probe(self):
        build = BUILD.read_text()
        self.assertIn('image_packages+=\' jsonfilter\'', build)
        self.assertIn('"PACKAGES=$image_packages"', build)


if __name__ == '__main__':
    unittest.main()
