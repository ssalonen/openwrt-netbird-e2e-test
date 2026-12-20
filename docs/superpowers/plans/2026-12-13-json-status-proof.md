# Structured NetBird Status Proof Implementation Plan

> Historical plan: the `guest_checks.py` text parser described below was removed by the [readability refactor](2026-12-20-python-e2e-readability.md). The active guest uses JSON status only; there is no text fallback.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the disposable OpenWrt guest's active text status proof with strictly validated, source-shaped NetBird JSON without weakening historical version/identity, target P2P/relay nonce, or cleanup gates.

**Architecture:** Keep `guest_checks.py`'s legacy text parser for existing negative/contract tests; place bounded JSON decoding and typed projections in a new `guest_status_json.py`. `guest_e2e.SystemRunner.status()` returns the private byte-bounded output of `netbird status --json`; `guest_e2e` obtains measured versions/IP from the typed projection and passes an explicit expected phase version to `guest_proof.prove_nonce`, which still checks the exact target before/after each fresh fetch.

**Tech Stack:** Python 3.14 on disposable OpenWrt `python3-light`/base (`json`, `os`, `subprocess`, `time`, dataclasses; prove every imported module in real guest), pytest/unittest, existing GitHub Actions workflow and QEMU fixture.

**Spec:** `docs/superpowers/specs/2026-12-13-json-status-proof-design.md` (user approved 2026-12-13). Old overarching spec: `docs/superpowers/specs/2026-12-12-python-e2e-orchestration-design.md`.

**Earlier scoped hosted-readiness decision (false-link subset; extended by the narrow Connecting follow-up below, not a relaxation of proof):**
The initial `_versions` checkpoint may poll a source-valid boolean `false` on
management or signal only after the same bounded JSON observation has passed
UTF-8, duplicate-key, type, size/depth, independent-version, root-IP, daemon
`Connected`, and *all-peer* validation. A false link is never proof: both links
and both measured versions must match before this checkpoint passes. Within its
existing 20 observations, a valid false link retries like a valid version
mismatch; ambiguous reads, JSON, peer data or daemon states fail immediately.
On exhaustion, the last observation's false link takes precedence over a
simultaneous version mismatch and yields only fixed `link-not-connected` plus
`status-versions-invalid`; otherwise a mismatch yields `version-mismatch`.
Proof pre/post, `_ip`, and one-shot `_final_version` continue using the strict
decoder, which rejects either false link. No nonce fetch or warm-up is allowed
at the version checkpoint. This is limited to the initial readiness checkpoint;
the earlier user-approved design does not approve any broader relaxation.

## Global Constraints

- Exact historical inputs remain PR #31525, `version_upgrade=true`, `conffile_upgrade=false`, `before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`; the proof is not a current-master upgrade.
- NetBird v0.82.0 and v0.84.0 use **`netbird status --json` only**; `-d` and `--json` are mutually exclusive. JSON root versions are strings, management/signal `.connected` booleans, peers `.details` an array or source-supported null for zero peers; v0.84 may add `vncServer` and a reduced overview without full status.
- Cap CLI stdout at 256 KiB **before UTF-8 decode**, terminate/reap on overflow/timeout, bound JSON depth to 32 (root=1), and choose finite source-compatible per-string/key/container/peer caps in Task 1. Reject duplicates at every depth, trailing/nonstandard data, wrong types, malformed unrelated peers, conflicting identities/target records. Do not print any raw JSON/guest/Docker line, exception context, URI or secret; fixed allowlisted diagnostics only.
- Historical proof-bearing pre/post observations require the exact phase's separately measured CLI and daemon version; fresh/conffile observations require both to equal measured installed-package version. Preserve package release/digest checks, measured local IP/identity/state across upgrade/reboot/server migration, old reference at baseline version through client-only proof.
- Target `Connected/P2P` or `Connected/Relayed` immediately before **and after** fresh nonce fetch; only first exact target `Idle/-` permits separate discarded warm-up. Wrong/missing pre-target may poll at most 30 times, malformed/read-failed status, missing control or version mismatch fail immediately, any post-fetch failure fails immediately. Wrong peer never proves target. No second provisioning NIC.
- **Approved narrow hosted-network follow-up, not a general retry policy:** Completed historical run 50519849544 passed x86, while ARM baseline target P2P reached fetch class `fetch-connect-or-timeout-possible` (uclient source exit 4 passed through by timeout) then `payload-invalid`; cleanup passed. Offline ARM image inventory found executable fetcher/wrapper paths, but does not establish that they ran or that the network caused exit 4. Retry only that exact possible-network fetch class, at most three proof fetches total, sharing the existing 30 pre-status polls, with a single one-second sleep between eligible attempts. Every attempted fetch must immediately follow a fresh strict target-transport observation binding *both* CLI and daemon phase versions; every completed fetch must immediately precede strict post-status and exact nonce comparison, even if a prior fetch failed. Only the first exact-target Idle warms up, regardless of poll index, never as proof. No retries for HTTP response, wrapper/other/runner failures, empty/wrong payload, read/parser/version failures or post-status rejection. On fetch/poll exhaustion preserve fixed `fetch-unavailable`/class/`payload-invalid`; failed retry sleep yields fixed `pre-retry-sleep-failed`/`status-transport-invalid` synchronized with host allowlist. Same nonce per run; a failed fetch provides no evidence. Behavioral RED/GREEN tests cover both transports, one/two/three network failures, budgets, target/wrong-peer/version transitions, terminal classes, nonce/post rejection and no extra fetch. Parent independent review and exact-head hosted both-architecture proof are still required; local GREEN is not hosted PASS.
- Keep serial LF/one CRLF complete-record allowlist, host prefix/server migration gate, cleanup readback, report artifact fields and PR #1 OPEN/draft. Do not merge or publish upstream. Do not install Python on a user's router.

## Review Focus

**Narrow initial-version Connecting follow-up (historical run 50524177042):**
Tagged v0.82/v0.84 `client/status/status.go` emits `netbirdIp` as a Go string:
Connecting may carry `""`. Its full renderer supplies `sshServer` with boolean
`enabled` and actual list `sessions` even when SSH is absent (`status.go:290–295`);
the reduced overview from `client/cmd/status.go:103–128` leaves `sessions:null`.
Only `decode_readiness_json` may project exact `Connecting` after complete
bounded JSON, independent numeric versions, both link booleans and *every* peer
validate. Empty root IP requires that full SSH witness; missing/null/invalid
IP remains invalid and valid bare/CIDR IP still validates all peers. Other
daemon states reject immediately. `_versions` polls at most 20 observations
and 19 sleeps; it passes only Connected + both expected versions + both true
links. On exhaustion, the last valid Connecting emits fixed
`E2E-VERSION-DIAG: daemon-connecting` immediately before first terminal
`FAIL: status-versions-invalid`, ahead of simultaneous false link/mismatch.
Read/schema errors reject immediately; no early control-subcategory catch/retry.
`decode_status_json`, `_final_version`, `_ip` and pre/post nonce proof remain
strict and one-shot where applicable. Host/filter exact-record allowlists pair
only complete LF or single-CRLF records. Local RED/GREEN and full gates do not
replace parent review or both-architecture exact-head hosted verification.

- Oversized or hung `status --json` child: stdout bound is enforced while reading, child killed/reaped before fixed error; Task 2 tests exact limit, over-limit, timeout and process cleanup.
- v0.84 reduced overview with versions but no detailed peer status: never counted as target missing/ready; Task 1 explicitly rejects it.
- Non-target `Connecting/-` and zero peers (`details:null` with `total=connected=0`): source-valid observations, not proof; Task 1 tests both and count contradictions.
- Duplicate JSON keys, duplicate target or conflicting identity under other IP: never first-wins; Task 1 tests nested duplicate, alternative peer and bool-versus-int counts.
- Stale daemon version or changed transport between fetch and post-status: no success marker; Task 3 tests both directions and keeps nonce timing.

---

### Task 1: Strict source-shaped JSON evidence

**Files:** Create `guest_status_json.py`; create `test_guest_status_json.py`; optionally extend `test_baseline_image.py` only if a new guest module import requires inventory/smoke change.

**Interfaces:** Produce `decode_status_json(raw: bytes) -> StatusEvidence` (immutable evidence with `daemon_version: str`, `cli_version: str`, `own_ip: str`, `daemon_status: str`, `management_connected: bool`, `signal_connected: bool`, and `peers: tuple[PeerEvidence, ...]`), `peer_state(evidence: StatusEvidence, peer_ip: str) -> str | None`. `peer_state` returns exactly `'Idle'`, `'P2P'`, `'Relayed'`, or `None`, raises fixed `GuestFailure('status-transport-invalid')` on ambiguous/malformed proof. `StatusEvidence` also distinguishes reduced/absent full status from zero peers so proof fails closed. Public constructor signatures can be adjusted before Task 2 only if documented in this plan and tests.

- [ ] **Step 1: Pin source fixtures and write failing decoder tests.** Store synthetic v0.82/v0.84 JSON fixtures shaped by tagged `client/status/status_test.go`, including distinct CLI/daemon values, root IP optional CIDR, `peers.{total,connected,details}`, optional v0.84 `vncServer`, zero peers `details:null`, target Idle, P2P and Relayed. Test `decode_status_json` measurements and `peer_state` for exact target versus wrong peer. Run `python3 -m unittest -q test_guest_status_json` and verify RED due to missing interface.
- [ ] **Step 2: Implement strict decoder and counts.** Require exactly one object, UTF-8 only, duplicate rejection via `object_pairs_hook`, `parse_constant` rejection, trailing rejection, depth 32 root=1, bounded strings/objects/arrays/peers, exact types (bool not int); never include raw context in `GuestFailure`. For `details` array require `total == len(details)`, `connected == number(status=='Connected')`, and `0 <= connected <= total`; accept null only with both zero, as target missing. Validate all source-supported non-target `Idle/-`, `Connecting/-`, `Connected/{P2P,Relayed}`; reject unknown pairs. Reject duplicate target IPv4, conflicting duplicate nonempty public keys/FQDNs when source-shaped populated values identify the same peer, malformed unrelated peers, wrong/bad IPv4/CIDR and wrong-type peer fields. A reduced status with missing peer/control structures must fail, not produce an Idle/missing proof. Preserve unknown bounded non-proof v0.84 fields but never let them override required proof paths. No new guest stdlib dependencies without image import smoke.
- [ ] **Step 3: RED/GREEN adversarial tests.** Wrong management/signal or daemon status, duplicate keys at root and nested objects, appended second document, garbage, `NaN`, deep/oversized JSON, bool counts, malformed unrelated peer, duplicate target and identity, contradictory target, secret-bearing unknown field, empty `details:null`, source-valid `Connecting/-`, wrong-peer Connected while target Idle. Assert only fixed `GuestFailure` code and no exception `__context__`/private text. Run `uv run --offline --no-project --with pytest --with pyyaml python -m pytest -q test_guest_status_json.py` and full unittest/pytest suites after last edit.
- [ ] **Step 4: Commit only Task 1 code/tests** and write exact RED/GREEN/full-suite/static results to this plan's ignored task report; no push.

### Task 2: Bounded CLI status and version/IP projections

**Files:** Modify `guest_e2e.py`, `test_guest_e2e.py`, `test_baseline_image.py` if import smoke changes; adjust `guest_status_json.py` only for Task 1 interface defects with new RED/GREEN tests.

**Interfaces:** Consume `decode_status_json(raw: bytes) -> StatusEvidence`. Add `SystemRunner.status_json() -> bytes` executing only `('netbird','status','--json')` without `-d`, returning at most 256 KiB of stdout; leave the old `status()`-text entrypoint available only until Task 3 cuts over `GuestRunner.status() -> bytes` and deletes/isolates the old active call. `_versions(runner, expected)` and `_ip(config, runner, expected=None)` consume `status_json()` for typed JSON measurements; `_proof` forwarding is Task 3, not an unreviewable half-cutover in Task 2. For version-phase `_proof`, forward `expected_version` to Task 3. Fresh/conffile expected version comes from measured installed package DB, never a hard-coded candidate.

- [ ] **Step 1: Failing SystemRunner subprocess tests.** Assert `status_json()` exact args, stdout/stderr privacy, byte cap at limit and limit+1, invalid UTF-8, no stdout/timeout, terminated and reaped child with synthetic secret on stderr/stdout; no private exception/record emission. Use injected fake process/OS seam only at subprocess boundary, and a real bounded local child for overflow/timeout. Run `python3 -m unittest -q test_guest_e2e` to verify RED.
- [ ] **Step 2: Implement bounded byte reader.** Use a deadline and incremental nonblocking `os.read`/`os.set_blocking` (or equivalently verified already-installed guest primitive); ensure no deadlock and reap on all paths; no full `communicate()` capture. Convert failures to fixed `GuestFailure` without raw context. Keep existing private fetch/checksum behavior unchanged.
- [ ] **Step 3: Failing mode/version/IP tests.** Replace only active `guest_e2e` status calls with typed JSON measurements; retain distinct measured daemon/CLI checkpoints, IP serial marker and continuity through baseline, APK upgrade, reboot, server migration and final relay. Exercise fresh/conffile/version `main` share layouts and keyless checkpoint flow with source-shaped JSON; retain existing shell/text negative tests. Run focused RED then GREEN; full suite after last edit.
- [ ] **Step 4: Commit scoped code/tests** and report exact commands/results; no push.

### Task 3: Phase-version-bound target nonce proof

**Files:** Modify `guest_proof.py`, `guest_e2e.py`, `test_guest_proof.py`, `test_guest_e2e.py`, possibly `guest-failure.py`/`host_scenario.py` and their tests **only** if adding fixed diagnostic categories; do not broaden existing marker allowlists without parity tests.

**Interfaces:** Consume `decode_status_json(raw: bytes) -> StatusEvidence` and `peer_state(evidence, peer_ip)`. Extend `prove_nonce(runner: GuestRunner, *, peer_ip: str, path: str, expected: str, transport: Transport, expected_version: str, attempts: int = 30) -> None`. Runner status returns private JSON bytes. Explicit expected version is baseline for baseline proof, candidate for client/server proofs, measured installed package for fresh/conffile.

- [ ] **Step 1: Failing pre/post proof tests.** Source-shaped JSON target Idle then P2P, first-only discarded warm-up, wrong peer no warm-up, wrong pre-transport no proof fetch, pre retry bound, malformed/read-failed status and missing controls/version mismatch immediate fixed failure, post-fetch P2P→Relayed and inverse immediate failure, duplicate target and bad unrelated peer, payload mismatch, distinct nonce paths. Assert fetch/status call order and absence of success marker. Run `python3 -m unittest -q test_guest_proof` and verify RED before code.
- [ ] **Step 2: Switch active observation only.** Replace `SystemRunner.status()` with byte-returning `status_json()` behavior and remove/isolate the interim text active call (legacy text parser tests may still invoke their parser directly). Check versions and control links from each JSON evidence, then exact target state; keep one real status call before and one immediately after each nonce fetch, no sleep/warm-up in between. Map JSON failures to fixed categories only; old text `target_state` remains for legacy negative tests, never as runtime fallback.
- [ ] **Step 3: Phase integration and privacy tests.** `guest_e2e` `_proof` supplies expected version in all modes/phases; verify fixed serial version and ordered historical client/server prefix plus cleanup-gated report contract with `test_host_scenario.py`, `test_guest_failure.py`, `test_upgrade_runtime.py`. Synthetic JSON secrets in parser failures must not leak via guest CLI, host failure excerpt or report. Full unittest/pytest and harness after last edit.
- [ ] **Step 4: Commit scoped code/tests** and record exact results; no push.

### Task 4: End-to-end review and exact-head hosted gate

**Files:** Update `README.md` and design/status documentation only for actual active JSON implementation; no changes to workflow inputs/report schema. Add or adjust `verify-image-inventory.py`/image tests only if real new imports require it. This task is verification/integration; if a regression is found, make a RED test then the smallest fix and review it before publication.

- [ ] **Step 1: Run fresh complete local verification at final head.** `python3 -m unittest discover -q`; `uv run --offline --no-project --with pytest --with pyyaml python -m pytest -q`; `python3 test_harness.py`; Python compile; Bash/sh syntax; ShellCheck; YAML parse; `git diff --check`; confirm no raw private refs, tracked ignored report, new guest import gap, or accidental host fixture/serial contract change. Record pre-existing lint findings separately.
- [ ] **Step 2: Independent whole-change security/spec review.** Generate exact pre-JSON-base-to-head diff package and obtain no open Critical/Important findings; review target uniqueness, version binding, caps/termination, untrusted JSON exception/privacy and mode coverage. Address findings with a RED/GREEN fix and scoped re-review, then repeat Step 1 at the final head.
- [ ] **Step 3: Fork-only publication preflight.** Verify worktree clean; local head descends from the exact remote fork `test/conffile-upgrade` head; diff contains only intended files; PR #1 is OPEN/draft; ignored reports not tracked. Fast-forward push only that branch, re-read remote SHA and PR head OPEN/draft. No merge or upstream publication.
- [ ] **Step 4: Run historical hosted workflow at exact pushed head.** `gh workflow run e2e.yml --repo ssalonen/openwrt-netbird-e2e-test --ref test/conffile-upgrade -f pr_number=31525 -f version_upgrade=true -f conffile_upgrade=false -f before_packages_commit=3020ccdc87299dd64d2cfdc9a39c8a191b16191c`. Require completed run `headSha` equals push, both builds and guest runtime stages, measured baseline 0.82.0-r1 → candidate 0.84.0-r1, reference old version through client-only, distinct target P2P and forced relay nonce proofs before/after fetch, same-disk continuity, independent cleanup PASS and aggregate report PASS. Only filter complete fixed allowlisted job-log marker suffixes; inspect sanitized reports separately. If failed, diagnose from measured fixed code and retain draft, never borrow old shell PASS.
- [ ] **Step 5: Record exact run URL/head and remaining gaps.** Deliver to user for their own draft-PR review; never remove draft label.
