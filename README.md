# OpenWrt NetBird QEMU E2E

Standalone, disposable OpenWrt package test on standard GitHub-hosted x86_64 and arm64 Ubuntu runners. Requires no separate repository checkout or permanent runner network changes.

## Run

In this repository, open **Actions → NetBird E2E**, select **Run workflow**, and enter the **OpenWrt packages PR number** (for example, `30896` for master or `30895` for `openwrt-25.12`). No SHA, image URL, or checksum is needed. The workflow reads the PR head SHA from GitHub, accepts `master` or an `openwrt-X.Y` stable branch (such as a future `openwrt-26.1`), and checks that the PR changes the NetBird package Makefile. It fetches that exact PR ref and fails if the head changes before the build.

For a `master` PR, the build uses matching x86/64 and armsr/armv8 **OpenWrt master snapshot** SDKs and ImageBuilders. For a stable PR, it discovers the newest completed `X.Y.Z` release in that PR's `openwrt-X.Y` line with SDK and ImageBuilder archives for **both** guest targets; it does not silently switch to another line or an RC. The selected release is fixed for the entire workflow run. Snapshot builds move; the report records each architecture's actual firmware version and full commit, exact SDK/ImageBuilder archive names, download URLs and SHA-256 hashes, PR commit, package/image hashes, runtime guest and Docker peer NetBird versions, and every E2E and cleanup assertion. Find the combined Markdown report under the workflow's **Summary** and **NetBird-E2E-report** artifact; each architecture job also has its own summary. Build jobs show only a short outcome; on failure their complete output is downloadable as `build-log-<architecture>` for two days.

The workflow needs no prebuilt image, APK URL, or long-lived credentials:

1. On x86_64 GitHub-hosted build runners, cross-compile the NetBird package from the resolved PR head using the matching checksum-verified release or snapshot x86/64 and armsr/armv8 SDKs.
2. Re-sign only temporary copies of the built APKs into signed local APK v3 repositories; build x86_64 and arm64 OpenWrt images with matching ImageBuilders.
3. Upload architecture-specific images and SHA-256 manifests as workflow artifacts. Download and verify the manifest on each target-architecture GitHub-hosted runner.
4. Boot the upstream combined NetBird server fixture, create an ephemeral owner/PAT and a two-use setup key, and enroll a known-good Docker peer. In fresh/conffile modes the fixture and reference use the candidate package version; in version-upgrade mode they start at the selected baseline version. Only the server moves to the candidate version in the final historical stage; the reference stays at baseline.
5. Boot the OpenWrt guest with **only one TAP NIC**, enroll it, require P2P plus a fresh overlay nonce, restart with `NB_FORCE_RELAY=true`, and require `Relayed` plus a second, distinct nonce.
6. Read back cleanup: no named namespace, host TAP/bridge/gateway, fixture container, peer, payload server, firewall rule, temporary image, or fixture credential directory.

In fresh and conffile modes, the control-plane fixture and Docker reference peer use the PR Makefile's NetBird version; in version-upgrade mode both start at the selected before-state version and only the server subsequently upgrades. The report checks measured guest and reference daemon versions at the relevant stages. The fixture uses HTTP on an ephemeral CI runner and synthetic credentials only; do not expose it on a non-disposable host. The guest receives its disposable key through a temporary **read-only 9p share**, never as a serial-console command or QEMU argument. `run-e2e.sh` only launches `run_e2e.py`; Python resource contexts own reverse-order cleanup, including forwarding/firewall restoration, followed by the independent `verify-cleanup.sh` read-back gate.

## Optional upgrade modes

- `conffile_upgrade=true`: keep the existing same-version, one-release-bump test. Install the base APK in the guest image, apply the PR APK before enrollment, and check certificate contents and modes. This mode is intended for conffile-only PRs.
- `version_upgrade=true`: for a `master` PR whose NetBird **version** is newer than the selected before-state package. By default, resolve and pin the latest live `openwrt/packages` master SHA plus its Makefile version/release at dispatch, independently of the PR base, and pin the PR head. For a historical regression, optionally supply `before_packages_commit` as an exact full 40-character SHA of a **strict ancestor of current master**; this selects the package before-state at that commit while the report also records the current master SHA and labels the run historical. Reject malformed, unrelated, equal or newer baselines. This override cannot be used with the other modes. Build the baseline APK into a 512 MiB ext4 guest and carry the candidate APK over read-only 9p. The staged gate holds the **Docker reference peer at the baseline version throughout** and tests, in order:
  1. Old guest + old server/reference: enroll the baseline once; attest daemon/CLI and APK versions, authenticated peer ID and overlay IP; prove target-peer P2P plus a distinct nonce.
  2. New guest + unchanged old server/reference: upgrade the installed APK in place, preserve state/peer ID/IP and keyless reconnect across a same-disk reboot; prove target-peer P2P and forced relay with distinct fresh nonces. The server transition cannot start until this intermediate checkpoint succeeds.
  3. New guest + new server with **old Docker reference unchanged**: replace only the owned server service image using its original config and volumes, verify live image/mounts, same-container management API readiness (`GET /api/instance`, HTTP 200 and `setup_required: false`), optional Docker Health, and both peers' authenticated IDs and reference version/IP, then resume the guest for fresh target-peer P2P and forced-relay nonce proofs. Measure guest and reference daemon versions again after the last relay; neither a successful build nor an earlier phase can substitute for the final transport gate.

  The report shows baseline, client-only and server-only stage verdicts separately, the measured guest/reference versions and checked old/new server images, plus cleanup. Missing, false or out-of-order stage evidence fails closed. Host migration failures write a minimal failure result with an allowlisted `server_migration_reason` even without a final guest marker; a failed stage never becomes a partial PASS. For the explicit historical replay of PR #31525, `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c` selects **0.82.0-r1** and PR head `ceba1bbb1bdea4ef601c043b7705437cc97aa993` supplies **0.84.0-r1**. This older master snapshot is **not today's live master** (already 0.84.0-r1); do not label it a current-main upgrade.

  The state check requires valid `default.json` under `NB_STATE_DIR=/root/.config/netbird`, a stable private-key digest retained **only on the disposable guest disk**, the same management endpoint, and the same `profiles.v1` directory inode before/after upgrade and reboot. Profile JSON and migration files, if present, must parse successfully. A default-only account may legitimately have an **empty** `profiles.v1` directory; making it nonempty would be a false requirement. No private-key value or digest is printed or uploaded. The host compares the authenticated fixture peer ID before and after without printing it. The report labels the baseline SDK-built APK and ImageBuilder-re-signed baseline APK hashes separately from the candidate PR-head APK hash, each alongside its version/release. Missing state, disk space, API identity, or any marker fails the mode; the report cannot turn fresh-install markers into an upgrade PASS.

These boolean inputs are mutually exclusive. Leave both unset for the ordinary fresh-install P2P/relay smoke test. The mode-specific guest and fixture resources are disposable; neither mode receives a GitHub token in its untrusted PR build. The full in-guest upgrade has not been locally exercised by the lightweight unit and lint checks; require the full hosted-runner report from **both** architectures before claiming a real runtime PASS.

## Local checks

Run from the repository root with `pytest`, `PyYAML`, `shellcheck` and `yamllint` installed (for example, `uv run --no-project --with pytest --with pyyaml python -m pytest` if the Python packages are not installed in the current environment). The runner preflight provisions an isolated Python venv with both pytest and PyYAML, then runs the full pytest suite (including Python host and serial-capture tests), unittest and harness contracts **with that same venv interpreter** rather than assuming system Python has PyYAML:

```sh
python3 -m unittest discover
python3 -m pytest
python3 test_harness.py
python3 -m compileall -q .
bash -n build-image.sh run-e2e.sh harness.sh server-phase.sh verify-cleanup.sh fixtures/upstream/*.sh
sh -n image-overlay/etc/rc.local guest-*.sh
shellcheck build-image.sh run-e2e.sh harness.sh server-phase.sh verify-cleanup.sh image-overlay/etc/rc.local guest-*.sh fixtures/upstream/*.sh
yamllint -d '{extends: default, rules: {line-length: disable}}' .github/workflows/*.yml
git diff --check
```

The active runtime is the `run-e2e.sh` → `run_e2e.py` launcher and `rc.local` → `guest_e2e.py` bootstrap, with Python helpers delivered over read-only 9p. `harness.sh run`, `server-phase.sh`, and the old guest scenario scripts are **legacy test fixtures**, not active scenario entrypoints: their standalone negative/contract tests still use them. `harness.sh build-image` remains a build adapter. Do not treat passing legacy shell tests as proof of the active Python scenario.

The ImageBuilder requests feed-resolved `python3-light` for every disposable mode. `verify-image-inventory.py` rejects an installed root missing `python3-light`, `python3-base`, `/usr/bin/python3` or its required module files; `rc.local` additionally fails closed if the actual guest cannot import the required modules and Python entrypoints. This is not a claim that both built images have been booted here. The historical image retains a 512 MiB rootfs; the guest measures available space before `apk add`. No Python is installed on a user's router.

`build-image.sh x86_64|arm64 OUTPUT_DIR` requires an x86_64 Linux host and the official OpenWrt release downloads. `run-e2e.sh x86_64|arm64 IMAGE` requires a disposable root-capable host with Docker, TUN and the architecture's QEMU binary. The x86 guest requests KVM (the GitHub-hosted x86 preflight found `/dev/kvm`); the GitHub-hosted ARM runner lacks `/dev/kvm`, so its arm64 guest uses TCG. The new Python runtime remains **unverified on both architectures** until a full hosted historical run at the refactored head passes all three stages and cleanup.
