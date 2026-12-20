# Remove inactive shell scenario implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new draft PR from merged `main` contains one Python E2E scenario and only the seven active shell infrastructure adapters.

**Architecture:** Keep `run-e2e.sh` → `run_e2e.py` and `rc.local` → `guest_e2e.py` intact. Move any unique negative contract from shell test doubles to the real Python host/guest/fixture helper before deleting the unused scripts and their tests. Keep active fixture commands and independent cleanup as shell boundary adapters.

**Tech Stack:** Python unittest/pytest, Bash/sh/ShellCheck, OpenWrt ImageBuilder/QEMU, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-20-shell-scenario-cleanup-design.md`

## Global Constraints

- Start at fork `main` merge SHA `dd3c6cf5a914236c612b720567329e90628f47cc`; never update the merged PR #1 branch.
- Keep exact target transport pre/post fresh nonce, strict JSON parser, guest state, baseline/candidate versions, three-stage upgrade and independent cleanup gates unchanged.
- No raw Docker/guest/serial output or private identifiers in published logs/reports; use only fixed allowlisted diagnostics.
- Do not delete `build-image.sh`, `run-e2e.sh`, `verify-cleanup.sh`, `fixtures/upstream/*.sh`, `rc.local`, `peer-identity.py`, `guest-failure.py`, `serial-console.py`, or `guest_checks.py` without independent reachability proof.
- Historical `PR #31525` replay uses explicit `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`, not today's live master.

## Review Focus

- Guest output with synthetic secrets must not leak via helper or host failure paths; cover in fixture/host tests.
- Missing/duplicate/empty/invalid peer IDs must fail authenticated identity lookup, never resume server phase.
- Malformed and stale server-stage records must not authorize guest resume or publish untrusted data.
- Hostile ambient upgrade flags/credentials must not redirect the active fixture or expose private config in the HTTP docroot.
- A split or unterminated serial failure/success marker must not masquerade as proof; the active 1200-second version-upgrade deadline must be set.

---

### Task 1: Preserve unique active identity and server-helper tests

**Files:** Modify `test_server_upgrade.py`, create `test_peer_identity.py`, optionally extend `test_host_scenario.py`; delete `test_server_phase.py` after it has no unique active coverage. Keep the fixture helper `fixtures/upstream/upgrade-server.sh`.

**Interfaces:** Tests call `peer-identity.py`'s `peer_id(url, pat, ip)` and existing Python `host_scenario.migrate_server(...)`, `test_server_upgrade.run(...)`; the exact migration stage/host failure codes already defined in Python remain authoritative.

- [ ] Step 1: Write a separate authenticated lookup test for one matching peer and missing/duplicate/empty/invalid IDs, and a cross-boundary test that pipes a fixed stage from real `upgrade-server.sh` into the Python host stage validator; show RED where the active negative coverage is missing.
- [ ] Step 2: Run focused pytest and confirm the test fails for the absence of the migrated active boundary, not a syntax error.
- [ ] Step 3: Replace `test_server_upgrade.py`'s two imports of the legacy `phase` fixture with active host fixture or native Python call; retain fixed stage/no-resume/secret-negative checks, then delete `test_server_phase.py`.
- [ ] Step 4: Run focused unittest/pytest; assert no remaining executable reference to `server-phase.sh` outside historical docs; commit scoped test changes plus `server-phase.sh` deletion.

### Task 2: Retire guest-shell scenario and its shell-only tests

**Files:** Delete `test_upgrade_runtime.py`, `guest-version-upgrade.sh`, and six `guest-*.sh` helpers; extend `test_guest_checks.py`, `test_guest_e2e.py`, `test_guest_proof.py`, `test_guest_status_json.py` or `test_host_runtime.py` only for genuinely missing active behavior. Preserve `peer-identity.py`, `guest-failure.py`.

**Interfaces:** Existing Python `StateSnapshot`, `installed_package`, bounded status reader and `prove_nonce` APIs remain unchanged; test guest mode entrypoint via `guest_e2e.main` and host result via `host_scenario`.

- [ ] Step 1: Map each shell-only test family to an active Python test; add a focused negative test first where a relevant behavior is not covered; run it RED.
- [ ] Step 2: Implement only required active-test fixture changes, then delete old shell test/scenario files, no production proof changes absent an observed defect.
- [ ] Step 3: Run focused active guest and host tests, then full unittest and pytest; commit deletion/test changes.

### Task 3: Retire old host harness and update live documentation/CI

**Files:** Delete `harness.sh`; modify `test_harness.py`, `test_serial_console.py`, `README.md`, `.github/workflows/runner-preflight.yml` and other *live* references. Historical specs/plans receive a small supersession note rather than rewritten history.

**Interfaces:** Active `host_runtime.PayloadServer`, `HostResources` and `VmRunner` own nonce docroot, private share and serial deadline; `run-e2e.sh` stays a wrapper.

- [ ] Step 1: Add active negative test that docroot excludes secrets and hostile ambient env cannot redirect the fixture, and assert `VmRunner` uses the 1200-second version deadline. Run RED for the missing boundary if any; retain existing tests if already sufficient.
- [ ] Step 2: Remove shell-source extraction tests and duplicate script, keep behavioral launcher/serial/mode tests. Update README and preflight syntax/ShellCheck lists to retained shell only.
- [ ] Step 3: Search active code/workflow/test/docs for deleted file names; only historical references may remain, with an explicit supersession note. Run focused tests and syntax checks; commit.

### Task 4: Integration, review and delivery

**Files:** No new production files unless a verified regression demands them. PR description covers removal boundary and verification.

- [ ] Step 1: Run fresh full unittest, pytest with PyYAML, standalone `test_harness.py`, Python compile, Bash/sh syntax, ShellCheck, yamllint, `git diff --check`, and tracked-file/reachability inventory at final HEAD.
- [ ] Step 2: Obtain independent scoped review and fix every Critical/Important finding with fresh full gates. Verify diff from `origin/main` contains only intended deletions/tests/docs.
- [ ] Step 3: Push only `refactor/remove-legacy-shell-scenarios` to the fork, open a **new draft PR** against fork `main`, read back PR number/head/base/draft.
- [ ] Step 4: Dispatch the explicit historical workflow on the PR head, read completed `headSha`, both per-arch sanitized reports and combined report/cleanup. Do not equate an earlier PR #1 PASS or local suite with the new head's runtime verdict. Leave draft and report any failure honestly.
