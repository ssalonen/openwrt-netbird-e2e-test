# Staged NetBird Guest and Server Upgrade Implementation Plan

> Historical plan: the 2026-12-20 shell-scenario cleanup supersedes retained-shell instructions here; use the live README and workflow for current commands.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prove a pinned historical OpenWrt NetBird guest upgrade before and after a state-preserving server upgrade, with the old Docker reference peer fixed throughout.

**Architecture:** Select the baseline version as the historical mode's initial fixture server and reference image, leaving other modes unchanged. Synchronize a guest's intermediate completion marker with a host-only server image transition inside the same disposable fixture. Require separate phase evidence and exact measured versions in the fail-closed architecture report.

**Tech Stack:** Bash/POSIX shell, Python `unittest`, Docker Compose upstream fixture, QEMU/9p, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-06-staged-netbird-upgrade-design.md`

## Global Constraints

- Phase 1: baseline OpenWrt guest + baseline Docker peer + baseline server; Phase 2: candidate OpenWrt guest + unchanged baseline Docker peer/server; Phase 3: candidate guest + unchanged baseline Docker peer + candidate server.
- At each phase require target-peer transport and distinct nonce over P2P; require forced relay for intermediate and final phases. Keep existing same-disk reboot and identity/IP/state gates.
- Historical **master before-state** commit `3020ccdc87299dd64d2cfdc9a39c8a191b16191c` (`0.82.0-r1`), OpenWrt PR #31525 candidate head `ceba1bbb1bdea4ef601c043b7705437cc97aa993` (`0.84.0-r1`) are the acceptance replay. PR #31525 has since merged, and today's live master is `0.84.0-r1`; do not present `0.82` as current master. Logic remains generic for any valid baseline/candidate versions.
- No setup-key/PAT/private state/status dumps in CI logs/artifacts; keep existing root-owned disposable fixture and namespace cleanup; never publish PR #1 as ready.

## Review Focus

- Old server image fails to start after candidate image transition: report server migration failure without releasing the guest to claim success.
- Server migration accidentally resets volumes or reenrolls peers: reject on unchanged fixture identity/guest peer ID/IP and absence of any bootstrap or `down --volumes` in transition path.
- A stale phase marker or nonce from a prior boot: require ordered, exact markers and distinct per-phase nonce paths before a PASS.
- Fresh/conffile runs accidentally use baseline reference or server: retain candidate-version fixture and fail wrong measured reference version.
- A candidate guest fails against old server while old baseline passed: keep intermediate gate FAIL; don't let the later server upgrade substitute for it.

---

### Task 1: Select and attest the version-upgrade fixture

**Files:** Modify `run-e2e.sh`, `report.py`, `test_report.py`, `test_upgrade_runtime.py` (and `test_harness.py` if contract changes).

**Interfaces:** Historical mode derives `fixture_version` from `provenance.json`'s selected `base_package_version`; fresh/conffile derive it from `NETBIRD_TEST_VERSION`. `REFERENCE_NETBIRD_VERSION` is measured from the running Docker peer, not inferred from configuration.

- [ ] Add failing tests asserting baseline server/ref selection for version mode, unchanged candidate selection for other modes, and report rejection of wrong measured reference versions.
- [ ] Run targeted tests; confirm they fail because current fixture uses candidate version and report does not compare the reference version.
- [ ] Implement the minimal mode-specific fixture selection and fail-closed report comparison. Pin the fixture generator ref and server and peer images to the same selected baseline in historical mode.
- [ ] Run targeted tests and the whole local suite; commit a coherent slice.

### Task 2: Migrate only the server container without resetting state

**Files:** Create `fixtures/upstream/upgrade-server.sh`, `test_server_upgrade.py`; modify `run-e2e.sh`, `harness.sh`, `test_harness.py`.

**Interfaces:** `fixtures/upstream/upgrade-server.sh WORKDIR OLD_VERSION NEW_VERSION` consumes the owner-marked fixture directory and generated `docker-compose.yml`/`compose.ci.yml`; it produces a server-only compose image override and a verified running server with the existing data volume, config and URL. It never bootstraps or touches the reference peer.

- [ ] Add failing behavior tests with stubbed Docker/health calls: exact service and image, `up -d --no-deps --force-recreate`, owner validation, preserved config/volumes, no `down --volumes`, no reference container recreation, and explicit failure on unhealthy/wrong image. Capture the old reference's live version, overlay IP and authenticated peer ID before migration and remeasure all three afterward; wrong or missing values fail.
- [ ] Verify RED, implement scoped server transition and readback, verify GREEN. The host must compare the guest peer ID through `peer-identity.py` before and after the migration.
- [ ] Wire trusted fixture workdir/version into `harness.sh` only in version mode; add a host wait for the guest's intermediate marker followed by migration and a read-only 9p resume signal. Fail closed if either step times out. Before aborting a migration failure, write a minimal `e2e-result.json` with `server_migration=false` and one allowlisted `server_migration_reason` code, even when no final guest marker exists.
- [ ] Run local suite/shell checks; commit.

### Task 3: Separate guest's baseline, intermediate and final payload proofs

**Files:** Modify `guest-version-upgrade.sh`, `guest-failure.py`, `harness.sh`, `test_upgrade_runtime.py`, `test_harness.py`.

**Interfaces:** Guest emits distinct `UPGRADE-BASELINE-P2P-PASS`, `UPGRADE-CLIENT-PHASE-READY`, `UPGRADE-SERVER-P2P-PASS`, `UPGRADE-SERVER-RELAY-PASS`, and final measured-version markers. Host releases the final phase only after its server transition verifies.

- [ ] Add failing tests for phase order, unique baseline/intermediate/final nonce paths, exact target transport before/after each fetch, missing resume signal, and no final PASS before server transition.
- [ ] Verify RED; add a new per-phase P2P nonce and relay nonce to the disposable payload/config share. Preserve existing baseline P2P, in-place APK, keyless, reboot, state/IP/identity proof. After intermediate relay, wait for host; restart the guest daemon unforced and require fresh final P2P, then force relay and require final relay.
- [ ] Keep console failure diagnostics allowlisted; parse sanitized markers only. Run targeted + full local tests and shell checks; commit.

### Task 4: Fail-closed evidence and hosted proof

**Files:** Modify `harness.sh`, `report.py`, `test_report.py`, `README.md` (document historical and staged phases); test `test_harness.py`.

**Interfaces:** `e2e-result.json` explicitly contains baseline, client-only and server-only phase booleans and measured baseline/candidate guest versions, unchanged reference version, verified old/new server image versions; `render_arch(...)` requires all in version-upgrade mode and prints each stage's status.

- [ ] Add failing report tests for each absent/false phase, swapped old/new server version, wrong or unmeasured reference version/IP/ID after migration, missing cleanup, an allowlisted server-migration failure with no final guest result, and a fresh/conffile regression control.
- [ ] Verify RED; implement marker extraction, JSON generation and report checks; render the allowlisted `server_migration_reason` from a partial failure result without a guest success marker. Verify GREEN with the full Python suite, harness script, shell syntax, ShellCheck, YAML validation and `git diff --check`.
- [ ] Have an independent read-only review of the complete PR diff, address Important/Critical findings, then commit/push to the existing PR #1 branch without removing draft; verify remote head.
- [ ] Dispatch the explicit historical baseline run for PR #31525; read back both architecture reports and exact runtime/cleanup outcomes. If any stage fails, preserve the run link and safe failure reason; no partial PASS claim.
