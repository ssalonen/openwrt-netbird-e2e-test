# OpenWrt NetBird QEMU E2E

Standalone, disposable OpenWrt package test on standard GitHub-hosted x86_64 and arm64 Ubuntu runners. Requires no separate repository checkout or permanent runner network changes.

## Run

In this repository, open **Actions → NetBird E2E**, select **Run workflow**, and enter the **OpenWrt packages PR number** (for example, `30896` for master or `30895` for `openwrt-25.12`). No SHA, image URL, or checksum is needed. The workflow reads the PR head SHA from GitHub, accepts `master` or an `openwrt-X.Y` stable branch (such as a future `openwrt-26.1`), and checks that the PR changes the NetBird package Makefile. It fetches that exact PR ref and fails if the head changes before the build.

For a `master` PR, the build uses matching x86/64 and armsr/armv8 **OpenWrt master snapshot** SDKs and ImageBuilders. For a stable PR, it discovers the newest completed `X.Y.Z` release in that PR's `openwrt-X.Y` line with SDK and ImageBuilder archives for **both** guest targets; it does not silently switch to another line or an RC. The selected release is fixed for the entire workflow run. Snapshot builds move; the report records each architecture's actual firmware version and full commit, exact SDK/ImageBuilder archive names, download URLs and SHA-256 hashes, PR commit, package/image hashes, runtime guest and Docker peer NetBird versions, and every E2E and cleanup assertion. Find the combined Markdown report under the workflow's **Summary** and **NetBird-E2E-report** artifact; each architecture job also has its own summary. Build jobs show only a short outcome; on failure their complete output is downloadable as `build-log-<architecture>` for two days.

The workflow needs no prebuilt image, APK URL, or long-lived credentials:

1. On x86_64 GitHub-hosted build runners, cross-compile the NetBird package from the resolved PR head using the matching checksum-verified release or snapshot x86/64 and armsr/armv8 SDKs.
2. Re-sign only temporary copies of the built APKs into signed local APK v3 repositories; build x86_64 and arm64 OpenWrt images with matching ImageBuilders.
3. Upload architecture-specific images and SHA-256 manifests as workflow artifacts. Download and verify the manifest on each target-architecture GitHub-hosted runner.
4. Boot the upstream combined NetBird server fixture, create an ephemeral owner/PAT and a two-use setup key, and enroll a known-good Docker peer.
5. Boot the OpenWrt guest with **only one TAP NIC**, enroll it, require P2P plus a fresh overlay nonce, restart with `NB_FORCE_RELAY=true`, and require `Relayed` plus a second, distinct nonce.
6. Read back cleanup: no named namespace, host TAP/bridge/gateway, fixture container, peer, payload server, firewall rule, temporary image, or fixture credential directory.

The control-plane fixture and Docker reference peer use the version from the PR's NetBird Makefile; the report checks the guest's runtime daemon version against that package version. The fixture uses HTTP on an ephemeral CI runner and synthetic credentials only; do not expose it on a non-disposable host. The guest receives its disposable key through a temporary **read-only 9p share**, never as a serial-console command or QEMU argument. The runner's IP forwarding and tagged iptables rules are restored/removed in the harness exit trap.

## Optional upgrade modes

- `conffile_upgrade=true`: keep the existing same-version, one-release-bump test. Install the base APK in the guest image, apply the PR APK before enrollment, and check certificate contents and modes. This mode is intended for conffile-only PRs.
- `version_upgrade=true`: for a `master` PR whose NetBird **version** is newer than the selected before-state package. By default, resolve and pin the latest live `openwrt/packages` master SHA plus its Makefile version/release at dispatch, independently of the PR base, and pin the PR head. For a historical regression, optionally supply `before_packages_commit` as an exact full 40-character SHA of a **strict ancestor of current master**; this selects the package before-state at that commit while the report also records the current master SHA and labels the run historical. Reject malformed, unrelated, equal or newer baselines. This override cannot be used with the other modes. Build the baseline APK into a 512 MiB ext4 guest and carry the candidate APK over read-only 9p. Enroll the baseline once, attest its daemon/CLI and APK version, and capture its overlay IP plus the peer ID returned by the disposable fixture's authenticated `/api/peers` API. Remove the setup key before continuing. Apply `apk add` *while the enrolled baseline remains installed*, restart via `/etc/init.d/netbird`, check candidate daemon/CLI and installed release, and require the same IP, keyless reconnect and a fresh P2P payload. Reboot the same disk, require keyless reconnection, then force relay and require a distinct post-upgrade relay payload. Each payload fetch is bracketed by status probes proving **that exact target peer** is connected over the required transport both before and after the transfer. The final guest version is read from the live forced-relay daemon status, not from 9p config.

  The state check requires valid `default.json` under `NB_STATE_DIR=/root/.config/netbird`, a stable private-key digest retained **only on the disposable guest disk**, the same management endpoint, and the same `profiles.v1` directory inode before/after upgrade and reboot. Profile JSON and migration files, if present, must parse successfully. A default-only account may legitimately have an **empty** `profiles.v1` directory; making it nonempty would be a false requirement. No private-key value or digest is printed or uploaded. The host compares the authenticated fixture peer ID before and after without printing it. The report labels the baseline SDK-built APK and ImageBuilder-re-signed baseline APK hashes separately from the candidate PR-head APK hash, each alongside its version/release. Missing state, disk space, API identity, or any marker fails the mode; the report cannot turn fresh-install markers into an upgrade PASS.

These boolean inputs are mutually exclusive. Leave both unset for the ordinary fresh-install P2P/relay smoke test. The mode-specific guest and fixture resources are disposable; neither mode receives a GitHub token in its untrusted PR build. The full in-guest upgrade has not been locally exercised by the lightweight unit and lint checks; require the full hosted-runner report from **both** architectures before claiming a real runtime PASS.

## Local checks

```sh
python3 test_harness.py
python3 test_serial_console.py
python3 -m unittest discover
bash -n build-image.sh run-e2e.sh harness.sh verify-cleanup.sh fixtures/upstream/*.sh
sh -n guest-e2e.sh guest-version-upgrade.sh guest-status.sh guest-fetch.sh guest-state.sh guest-apk-error.sh
shellcheck build-image.sh run-e2e.sh harness.sh verify-cleanup.sh guest-e2e.sh guest-version-upgrade.sh guest-status.sh guest-fetch.sh guest-state.sh guest-apk-error.sh fixtures/upstream/*.sh
yamllint -d '{extends: default, rules: {line-length: disable}}' .github/workflows/e2e.yml
```

`build-image.sh x86_64|arm64 OUTPUT_DIR` requires an x86_64 Linux host and the official OpenWrt release downloads. `run-e2e.sh x86_64|arm64 IMAGE` requires a disposable root-capable host with Docker, TUN and the architecture's QEMU binary. The x86 guest requests KVM (the GitHub-hosted x86 preflight found `/dev/kvm`); the GitHub-hosted ARM runner lacks `/dev/kvm`, so its arm64 guest uses TCG. The full workflow, not the preflight, proves the overlay gate.
