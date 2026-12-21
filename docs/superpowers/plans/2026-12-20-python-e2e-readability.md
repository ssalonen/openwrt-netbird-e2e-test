# Python E2E readability implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Delete inactive text-status/parser/diagnostic paths and make host scenario phases readable by isolating serial evidence in one module, without weakening any active proof gate.

**Architecture:** `host_serial.py` owns exact record/marker/diagnostic evidence and ordered waits; `host_scenario.py` owns phase orchestration, server/peer measurements, ownership, result and cleanup. `guest_checks.py` retains only active `GuestFailure`, package inventory and state/checkpoint. `guest-failure.py` retains only active Python/boot fixed markers and safe excerpt pairing.

**Tech Stack:** Python unittest/pytest, hosted OpenWrt/QEMU + Docker fixture, Bash/sh/ShellCheck, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-20-python-e2e-readability-design.md`

## Global Constraints

- Work from merged fork `main` SHA `28e75ab781036d5757ec8093508552d1639e0963` on `refactor/simplify-python-e2e`. PR #2 is merged; never push its branch. User explicitly said "Tee se" for the preceding two-part simplification; deliver one new fork draft PR for human review, no merge/ready transition.
- Active guest uses bounded `netbird status --json` only. Keep full-schema unrelated-peer validation, expected CLI and daemon phase versions, exact target transport before/after each fresh nonce, Idle-only discarded warm-up, state/APK/ID/IP/reboot continuity and separate P2P/forced-relay proof.
- No raw guest/Docker/serial output or private identifiers in logs or artifacts. Match exact complete LF/optional-one-CR records; preserve first terminal failure and atomic eight-record excerpt, source-owned allowlists and reason–stage pairs.
- Host three-stage prefix validation precedes any server mutation, resume signal follows server/reference ID checks, cleanup is independent and can override success. Guest `rc.local` failures and Python guest five fixed codes remain accepted.
- QEMU 9p share must still deliver `guest_checks.py` plus all Python transitive imports; no new guest dependency, no production router changes, no NAS bridge.
- Historical replay must use `pr_number=31525`, `version_upgrade=true`, `conffile_upgrade=false`, `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`. Both arch builds/runtime/cleanup and combined report must PASS on **the final PR head**; prior heads are not evidence.

## Review Focus

- A malformed unrelated JSON peer must still reject before target proof. Task 1 verifies active decoder/proof tests survive removal of text parser.
- Secret-bearing or prefixed/doubled-CR/unterminated records cannot fabricate a diagnostic or first failure. Task 2 retains/retargets negative filter tests.
- A stale ready marker, invalid ordered prefix or exited collector cannot start server migration. Task 3 moves behavioral tests with exact byte parsing.
- A valid failure stage cannot be attributed to an unrelated terminal error, or orphaned by the eight-record cap. Task 2 verifies guest filter and Task 3 host parity.
- Import/module delivery changes must not break the QEMU guest share or mode entrypoints. Task 4 checks transitive share copies, local CLI routes and exact-head hosted run.

---

### Task 1: Remove unused guest text parser

**Files:** Modify `guest_checks.py`, `test_guest_checks.py`; leave active `guest_e2e.py`, `guest_status_json.py`, `guest_proof.py` unchanged.

**Interfaces:** Keep `GuestFailure(code)` with exactly the five currently valid fixed codes and `.code`; keep `installed_package(db, name)` and `StateSnapshot` public interfaces. Retire only old text-parser `parse_versions`, `target_state`, `target_idle`, `target_transport`, parser enums and helpers. Preserve package-inventory test at former `test_guest_checks.py:552–563` and all `StateTests` at `:566–726`.

- [ ] Write an active-contract test (in test_guest_checks.py or test_guest_e2e.py) that fails while text-parser entrypoints remain exported and verifies valid fixed `GuestFailure` still has no secret-bearing context; show RED.
- [ ] Remove text-only definitions/imports/fixtures/tests, retaining APK/state negatives including duplicate JSON keys, symlink ancestors, inode and cross-process checkpoint. Run focused unittest/pytest and bare unittest discovery; show GREEN.
- [ ] Search all tracked production Python and guest-share copy lists for retired names. Run full local suites; commit scoped deletion and test changes with git -c user.

### Task 2: Remove obsolete text/shell diagnostic surface

**Files:** Modify `guest-failure.py`, `host_scenario.py`, `test_guest_failure.py`, `test_host_scenario.py`, `test_serial_console.py` as needed.

**Interfaces:** Keep active `FAIL: package-invalid|state-invalid|status-versions-invalid|status-transport-invalid|payload-invalid` plus Python generic and `rc.local` boot failures. Keep active `TRANSPORT_DIAGNOSTICS` including `pre/post-parser-rejected`, `VERSION_DIAGNOSTICS`, `JSON_CATEGORIES`, `CONTROL_SUBCATEGORIES`, `PAYLOAD_DIAGNOSTICS`, `PAYLOAD_FETCH_CLASSES`, stage markers, `paired_server_stage`, and exact first failure/excerpt. Retire legacy shell-only English `FAIL:` strings, text `PARSER_CATEGORIES`/outside/SSH families, `FETCH_REASONS`/`E2E-FETCH-DIAG`, no-emitter `E2E-CANDIDATE-ACTUAL`, and unused standalone phase-verifier modes.

- [ ] Add a test proving a complete old shell/text marker does **not** enter the guest/host published excerpt while active JSON/version/transport/payload chains remain paired; run RED.
- [ ] Delete dead allowlists, parser-category/outside/SSH branches and old shell verifier code; retarget safety tests to active exact record, LF/CRLF, malformed/prefix/doubleCR/unterminated, first-failure, stage, JSON/version and payload chains. Preserve active reported reason and eight-record atomicity. Run focused unittest/pytest and full suites; commit.
- [ ] Check guest emitter → guest filter → host publisher parity for every remaining code; never publish an untrusted suffix or raw value.

### Task 3: Extract serial boundary from host scenario

**Files:** Create `host_serial.py`, `test_host_serial.py`; modify `host_scenario.py`, `test_host_scenario.py`, `test_harness.py`, `test_server_upgrade.py`, `test_guest_status_json.py` and any other active importers.

**Interfaces:** `host_serial.py` exposes `SerialEvidence`, `await_baseline`, `await_client_prefix`, `await_final`, and `_simple_final` (for `RunMode`). It owns PREFIX/FINAL/SIMPLE/stage allowlists, record reader, active diagnostic pairing and `_await`/`_prefix`; it imports only `host_runtime` and the private cached guest-failure loader, **never** `host_scenario`. `host_scenario.py` imports these and retains `migrate_server`, `_peer_status`, `_identity`, `_server_image`, `_execute`, `_verify_cleanup` and the three public run entrypoints. Keep second client-prefix check immediately before migration and guest-resume only after new container and peer ID checks.

- [ ] Write test importing serial interface from `host_serial` and prove exact LF/CRLF ordered phase and fixed first-failure behavior; run RED on missing module.
- [ ] Extract serial code without delegating proof to diagnostic markers. Consolidate repetitive `guest-failure.py` imports under one cached private loader. Move serial-only tests (not migration/cleanup tests) to `test_host_serial.py`; update all direct test and CLI importers to module owner; avoid re-exporting private names from scenario solely for tests. Run focused suite; show GREEN.
- [ ] Verify `run_e2e.py` still imports three run entrypoints and QEMU guest module copy list unchanged, then full suites; commit. Compare actual file sizes and test ownership, not just file count.

### Task 4: Reviewer map, whole-branch review and new PR

**Files:** Modify README's active-path section; add a short supersession note to historical plan if it still advertises text parser as active. No new proof code.

- [ ] Add a short `host: run_e2e.py → host_scenario.py (phases) → host_serial.py (serial evidence) / host_runtime.py (resources); guest: rc.local → guest_e2e.py → guest_status_json.py + guest_proof.py; report.py` map, and state that fixed diagnostics are triage, not proof.
- [ ] Run fresh bare unittest, full pytest with PyYAML, standalone harness, compile, syntax/ShellCheck for retained shell, yamllint, diff and tracked-file stale-name searches; measure before/after production/test lines. Independent task/whole-branch review, fix Critical/Important findings.
- [ ] Push only the new fork branch, open a **new draft PR** against fork `main`, read back exact head/base/draft. Put local evidence and hosted-pending explicitly in body.
- [ ] Dispatch the explicit historical x86_64+arm64 workflow on that exact head. Read completed run `headSha`, both sanitized architecture reports and combined report, including cleanup and strict P2P/relay nonce proof. Leave draft and report any failure honestly; update PR body only with verified exact-head evidence.
