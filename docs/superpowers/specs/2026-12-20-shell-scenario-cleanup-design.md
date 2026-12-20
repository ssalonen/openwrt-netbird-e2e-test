# Remove inactive shell scenario after Python cutover

## Intent
The merged Python E2E is the single executable scenario. Remove the older Bash host/guest scenario and its shell-only tests so a green legacy test cannot be mistaken for active coverage. Deliver a new draft PR from the merged `main`, not a new commit on PR #1's branch.

## Boundary
Delete `harness.sh`, `server-phase.sh`, `guest-version-upgrade.sh`, and `guest-apk-error.sh`, `guest-fetch.sh`, `guest-package.sh`, `guest-state.sh`, `guest-status.sh`, `guest-wait-version.sh`. They are absent from the hosted runtime and guest 9p share; their remaining callers are legacy tests. Keep the active `build-image.sh`, `run-e2e.sh` compatibility launcher, `verify-cleanup.sh`, the four `fixtures/upstream/*.sh` lifecycle adapters, and the minimal `image-overlay/etc/rc.local` boot adapter. Do not silently convert their privileged ImageBuilder/Docker/QEMU/cleanup command boundaries as part of deleting dead code.

## Behavior and safety
Retain source-owned Python negative coverage for shell-only assertions still relevant to the active path: authenticated peer-ID lookup rejects missing/duplicate/malformed IDs; server migration helper failures cannot resume the guest or publish private Docker output; host validates stage codes, client prefix and identity/version; payload docroot serves only nonce files and ignores ambient upgrade/credentials; serial collection remains passive with complete-record failure handling and the active 1200-second version-upgrade deadline. Remove shell-only expectations tied to `status -d`, legacy APK-log excerpts and old guest scripts only where active Python tests already cover the corresponding fail-closed behavior; no reduction in JSON-status, pre/post nonce, state/checkpoint or cleanup assertions. Keep actual helper tests for `fixtures/upstream/upgrade-server.sh`.

## Delivery
Update executable references in README, preflight workflow and source-oriented tests. Historical design/plan documents remain history, not runnable instructions; add a short note that the cleanup supersedes their retained-shell guidance. Run unittest, pytest, standalone harness, compile, syntax/ShellCheck on only retained scripts, YAML lint and diff checks on final head. Then dispatch the same explicit historical E2E (`PR #31525`, `version_upgrade=true`, `conffile_upgrade=false`, `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`) and require x86_64 plus arm64 build, runtime, cleanup and combined report PASS at the **new PR head**. No network namespace or bridge is added to the NAS; execution stays on hosted runners. Do not publish private serial/Docker output. Leave the new fork PR draft for human review; no merge or upstream publication.

## Approach choice
Selected: delete only unreachable duplicate shell scenarios and migrate unique negative tests to active Python boundaries. Keeping them preserves drift, while a blanket Bash-to-Python rewrite of the seven used infrastructure adapters is a separate, riskier change with no need for this cleanup. The Python scenario/proof code remains unchanged except where a missing negative test demonstrates an active defect.
