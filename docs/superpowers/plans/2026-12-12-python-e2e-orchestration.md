# Python OpenWrt NetBird E2E Refactor Implementation Plan

> Historical plan: the 2026-12-20 shell-scenario cleanup supersedes retained-shell instructions here; use the live README and workflow for current commands.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the host and disposable OpenWrt guest test-scenario orchestration with readable Python functions and typed internal failures, preserving the verified E2E gate.

**Architecture:** `run_e2e.py` owns fixture, reference, QEMU, phase handshakes, server transition and cleanup; `guest_e2e.py` owns the three guest scenarios. Supporting Python modules isolate status/transport/state parsing and host resources. Small shell entry shims remain only for OpenWrt boot, ImageBuilder and upstream fixture commands. The reporting artifact schema and workflow boundaries remain stable.

**Tech Stack:** Python 3 stdlib on host and OpenWrt `python3-light`, `subprocess`, `pathlib`, `dataclasses`, `json`; pytest/unittest; existing Docker/QEMU/OpenWrt shell tools as bounded subprocess adapters.

**Spec:** `docs/superpowers/specs/2026-12-12-python-e2e-orchestration-design.md`

## Global Constraints

- Work in durable isolated worktree `/home/minisami.guest/worktrees/openwrt-netbird-staged` on `review/pr1-staged-recovery`; keep delivery on existing fork `test/conffile-upgrade` and PR #1 draft. Do not merge or publish upstream.
- Preserve independent fresh, conffile and historical version modes; for historical replay use pinned packages baseline SHA `3020ccdc87299dd64d2cfdc9a39c8a191b16191c` (0.82.0-r1) and PR #31525 candidate head `ceba1bbb1bdea4ef601c043b7705437cc97aa993` (0.84.0-r1). These are test inputs, **not** hardcoded defaults in generic code.
- Keep old Docker reference `0.82.0` throughout the three historical phases; only guest then server changes. No change to signed APK/inventory, PR pinning, nonce, transport-before/after-payload, identity/state/IP, keyless, reboot or cleanup gates.
- Never print setup key, PAT, guest status/state, Docker or serial raw log, response body or connection string. Emit only fixed allowlisted failure reason/stage and sanitized numeric versions; do not put credentials in QEMU argv or artifacts.
- Require complete LF-terminated serial records (optional one CR) and the entire unique ordered client prefix before server mutation; management API readiness is not relay proof. Require same-run final P2P and forced-relay payload proofs on both architectures.
- Existing shell run `48944653211` at `0a5bd9b41c3862a13f0a15ca9d520017bbb86277` is the behavioral baseline only. A new exact-head hosted run is required after the Python refactor.

## Review Focus

1. If guest Python imports are absent on either architecture, the image/build or boot must fail with a fixed reason, never silently fall back to the shell test; pin this in Task 3.
2. If a collector exits after an embedded CR, NUL or unterminated marker, the host must not migrate the server or print raw console; pin this in Task 5.
3. If any Docker, namespace, QEMU or guest setup step fails halfway, cleanup must remove only owned resources and report failure when readback finds a leak; pin this in Task 4.
4. If the target peer goes Idle or changes transport during a nonce fetch, warm-up must be separate and the phase must fail closed; pin this in Task 2.
5. If candidate provenance, installed release or final measured daemon version differs, no phase or overall PASS can be rendered; pin this in Tasks 3, 5 and 6.

---

### Task 1: Guest status, package and private-state primitives

**Files:** Create `guest_checks.py`, `test_guest_checks.py`. Read old `guest-status.sh`, `guest-package.sh`, `guest-state.sh`, `guest-wait-version.sh` as behavior references; do not delete them yet.

**Interfaces:** `parse_versions(status: str) -> tuple[str,str]`, `target_transport(status: str, peer_ip: str) -> str`, `installed_package(db: str, name: str) -> tuple[str,str]`, `StateSnapshot.capture(root: Path) -> StateSnapshot`, `StateSnapshot.verify(root: Path, migrated: bool) -> None`; raise fixed-code `GuestFailure` (defined here) without embedding untrusted input. Keep parsing exact/duplicate-rejecting and private-state checks equivalent to old behavior.

- [ ] Write `test_guest_checks.py` against synthetic status, APK DB, and private-state trees. Negative cases: duplicate/missing versions, wrong/duplicate target peer, wrong release, malformed/symlinked/changed state and migrated directory continuity; assert errors contain no secret.
- [ ] Run `uv run --with pytest python -m pytest -q test_guest_checks.py`; confirm RED due to absent Python interfaces, not an unrelated environment error.
- [ ] Implement the minimal primitives using only stdlib modules actually provided by `python3-light` (or explicitly add required split modules), then rerun focused GREEN, existing status/state tests, full unittest+pytest and `git diff --check`.
- [ ] Commit this independent testable slice and write exact commands/output to ignored `.superpowers/sdd/2026-12-12-python-refactor/task1-report.md`. Parent obtains independent review before Task 2.

### Task 2: One target-peer transport and payload proof

**Files:** Create `guest_proof.py`, `test_guest_proof.py`; use `guest_checks.py`.

**Interfaces:** `Transport` enum (`P2P`, `Relayed`), `GuestRunner` protocol with `status() -> str`, `fetch(path: str) -> str`, `sleep(seconds: int) -> None`; `prove_nonce(runner: GuestRunner, *, peer_ip: str, path: str, expected: str, transport: Transport, attempts: int = 30) -> None` raises fixed `GuestFailure` and emits no proof marker by itself. A separate `warmup-nonce` fetch may wake Idle, but its result is discarded.

- [ ] Write behavioral tests for Idle→P2P, Idle→Relayed, wrong peer, wrong transport, transition before/after fetch, missing/distinct nonce and payload mismatch; force distinct proof path from warm-up. Verify RED first.
- [ ] Implement bounded proof with transport check immediately before and after the exact nonce fetch; suppress subprocess output on failure. Verify GREEN, full local suites and diff check; commit and report Task 2.

### Task 3: Readable guest scenario and disposable Python image

**Files:** Create `guest_e2e.py`, `test_guest_e2e.py`; modify `image-overlay/etc/rc.local`, `build-image.sh`, `verify-image-inventory.py`, relevant build/guest contract tests. Keep old guest shell scripts until post-cutover tests prove equivalence, then remove only unused ones.

**Interfaces:** `GuestConfig.from_share(root: Path) -> GuestConfig` with explicit versions/releases, peer IP, port, management URL, nonce paths and mode; `run_fresh(config, runner)`, `run_conffile_upgrade(config, runner)`, `run_version_upgrade_guest(config, runner)`. CLI `python3 /mnt/e2e/guest_e2e.py` selects by share marker; `rc.local` mounts 9p read-only and launches it with unbuffered console output. `GuestFailure` maps to fixed `FAIL:` line and nonzero exit; no raw exception/status/secret. State machine writes private on-disk reboot/checkpoint files so the **same disk** resumes without reenrollment.

- [ ] Test explicit scenario order and markers: baseline package/daemon/enrollment/state/P2P; host continue; candidate in-place APK and state/IP/keyless/P2P; same-disk reboot; old-server relay and client-ready; host continue; new-server P2P and relay and measured final daemon/CLI version before success. Negative tests for absent setup key, changed release/checksum, no continue, stale version, changed IP/ID/state and secret-bearing failure.
- [ ] Test fresh and conffile paths separately, including certificate sentinel content/mode preservation and P2P/relay payload. Write tests before code and observe RED; implement minimal scenario and verify GREEN.
- [ ] Request feed-resolved `python3-light` in the disposable ImageBuilder package list for every mode. Keep 512 MiB historical rootfs and measure headroom; size fresh/conffile images only as needed. Verify installed image inventory includes `python3-light`/`python3-base`, interpreter and exact modules (not just an index request). Guest boot prints only a fixed import-failure reason when missing; no fallback to shell. Test package list and installed-inventory rejection before implementation, then GREEN.
- [ ] Run full local suites, Python compilation, retained shell syntax/ShellCheck, diff check; commit and report Task 3. Parent review checks marker timing and typed error sanitization.

### Task 4: Host fixture and QEMU resource ownership in Python

**Files:** Create `host_runtime.py`, `test_host_runtime.py`; retain `fixtures/upstream/start.sh`, `bootstrap.sh`, `stop.sh`, `upgrade-server.sh` as checked command adapters. `build-image.sh` and `harness.sh build-image` remain build adapters. No workflow switch yet.

**Interfaces:** frozen `RunConfig.from_env(arch: str, image: Path, env: Mapping[str,str]) -> RunConfig` with `RunMode`; typed `HostGateError(reason: str, stage: str | None = None)` and `ResourceCleanupError`; `Fixture` context manager owns old server, disposable PAT/setup-key files and baseline Docker reference; `GuestVM` context manager owns per-run namespace/TAP/veth/NAT/QEMU/9p/serial collector; `run_checked(argv: Sequence[str], *, env, timeout, capture_private=True)` never includes captured output in exceptions. Keep `verify-cleanup.sh` read-back.

- [ ] RED tests for mode selection/inherited old-version variable in fresh/conffile, exact historical provenance/APK SHA, wrong native architecture, pre-existing `wt0`, insufficient image and nonexistent owned fixture; no side effects on preflight failure.
- [ ] RED tests with fake `ip`/`docker`/`qemu`/fixture commands for each acquisition failure and reverse cleanup; prove QEMU uses one TAP NIC and read-only 9p with no user NAT and no key in argv. Simulate secret-bearing stdout/stderr and require fixed error only. Preserve fixed result/exit contract.
- [ ] Implement narrow resource adapters; keep helper components real and fake only external CLI boundaries. Verify focused GREEN, full local suites, Bash syntax for retained adapters and diff check; commit and report Task 4. Parent review checks cleanup ownership and exception safety.

### Task 5: Python host phase coordinator and serial verdict

**Files:** Create `host_scenario.py`, `test_host_scenario.py`; modify `run-e2e.sh` to a tiny compatibility launcher or change `.github/workflows/e2e.yml` to `python3 run_e2e.py`; create `run_e2e.py`. Port `server-phase.sh` host predicates to Python, but keep the existing `fixtures/upstream/upgrade-server.sh` Compose migration helper and its fixed stage allowlist; replace old `harness.sh run` only after all scenario modes pass behavioral tests. Update `test_harness.py`, `test_server_phase.py`, `test_build_matrix.py` from shell-substring assertions to actual Python function/CLI behavior at the cutover.

**Interfaces:** `run_version_upgrade(config: RunConfig) -> None` should read like the spec's phase list; `run_fresh(config)` and `run_conffile_upgrade(config)` remain separate. `SerialEvidence` parses complete LF/optional-CR records; `await_baseline`, `await_client_prefix`, `await_final` reject incomplete/reordered/duplicate proof. `migrate_server` verifies old reference, authenticated IDs, executes owned migration and its fixed stage diagnostic, verifies management API/unchanged reference/guest IDs, then writes the host continue marker. On any failure, write only the existing fail-closed partial `e2e-result.json` reason; on success write **exact** existing schema from measured daemon versions and assertions, never expected config values disguised as measurements.

- [ ] RED tests for the three top-level scenario call orders, exact artifact JSON fields, LF/CRLF vs embedded controls/NUL/partial tails, missing markers, collector exits vs elapsed timeout and synthetic secret in every diagnostic path.
- [ ] RED tests for migration not starting before full client prefix, wrong reference version/IP/identity, missing API readiness, upgrade helper stage codes/override failure, failed resume write, final P2P/relay/nonce failure and cleanup failure. Verify no partial or stage PASS can contradict a failed assertion.
- [ ] Implement and switch the workflow's runtime entrypoint; keep prepare/build/report jobs and their env/paths unchanged. Leave old shell run paths as explicitly unused compatibility shims only if needed for existing callers; remove stale source-inspection tests rather than weakening a gate. Verify focused GREEN, full local suites, syntax/lint and diff check; commit and report Task 5. Parent review checks host+guest integration with real local parsers and simulator seams.

### Task 6: End-to-end evidence and final review

**Files:** Update `README.md`, design/spec descriptions, tests and workflow only if needed for the real cutover; remove obsolete all-in-one shell scenario scripts when no caller remains. Preserve ignored progress reports in worktree until human review.

- [ ] Run full unittest, pytest, harness contract, Python compile, retained shell syntax, ShellCheck, YAML lint and `git diff --check`. Validate the installed OpenWrt Python interpreter/modules in **both** built images (or make runtime import smoke a fail-closed gate) and check no private data in emitted logs/artifacts.
- [ ] Generate review package from pre-refactor `0a5bd9b…` to HEAD. Independent whole-branch review must find no unresolved Critical/Important; fix in one scoped wave and re-review. Check all named old assertion families retain negative tests.
- [ ] After local review, fast-forward only the authorized fork branch `test/conffile-upgrade`, read remote and draft PR #1 head back, dispatch historical workflow with `pr_number=31525`, `version_upgrade=true`, `conffile_upgrade=false`, `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`; wait for both architecture runtime and report jobs. Inspect only allowlisted guest/Docker markers and downloadable sanitized reports, never raw logs.
- [ ] Require both x86_64 and arm64 reports to attest three ordered stages, measured 0.82.0→0.84.0 guest and fixed old reference, independent final P2P/relay payload/transport, identity/state/IP preservation and cleanup PASS at the **new** head. If failed, diagnose without weakening proofs, keep draft and report exact blocker. Never remove the draft label or merge without the user's review.
