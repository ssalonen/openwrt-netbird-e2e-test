# Staged NetBird Guest and Server Upgrade E2E

## Intent

Make the historical OpenWrt NetBird version-upgrade mode test one variable at a time. The pinned `before_packages_commit` selects `0.82.0-r1` from an **older `openwrt/packages` master commit** (the before-state); OpenWrt PR #31525 supplies `0.84.0-r1` as the candidate package. This is a historical master-to-PR comparison, **not** a claim that today's live master still has `0.82`. An old guest cannot currently prove P2P against the new server/reference fixture, although old-with-old and new-with-new fresh controls pass on both GitHub-hosted architectures. The test must not mask this with a relaxed transport assertion.

## Selected approach and alternatives

Use one disposable fixture and one same-disk guest across three ordered phases, with the **Docker reference peer fixed at the old version throughout**:

1. Old OpenWrt guest + old Docker reference peer + old server. Prove actual old daemon/CLI and APK versions, enrollment, target-peer P2P transport and a distinct nonce over the overlay. Capture the guest's management peer ID and overlay IP without logging credentials.
2. In-place upgrade **only the OpenWrt guest** to the candidate APK. Keep the old reference peer and old server unchanged. Prove the new guest daemon/CLI and APK versions, state/identity/IP preservation, keyless reconnect and same-disk reboot. Prove target-peer P2P and forced-relay transport with distinct new nonces while the server remains old. Mark this transition independently in the report.
3. Upgrade **only the server container image** to the candidate version, preserving the original fixture directory, config, Docker volumes, PAT, guest/reference peer registrations, and management URL. Do not rerun bootstrap or `down --volumes`; keep the old Docker reference peer. Recheck server readiness via the validated new container's bridge IP on its configured `server.listenAddress` using unauthenticated `GET /api/instance` (curl success, HTTP 200, bounded exact JSON object with `setup_required: false`), then peer ID/IP continuity, then require fresh target-peer P2P and forced-relay payload proofs with distinct nonces. Mark this transition independently in the report.

Rejected: starting on the candidate server (the old guest fails P2P before the upgrade); changing the guest, reference peer, and server together (cannot localize failure); dropping the baseline or intermediate P2P gates (would produce false upgrade evidence).

## Interface and boundaries

- Fresh-install and conffile modes retain their candidate-version fixture and current verdicts. Only `version_upgrade=true` pins the fixture server and Docker reference peer to the selected baseline version.
- The build's selection/provenance remains anchored to the exact baseline packages SHA and PR head; runtime must attest guest and reference versions independently. The reference version must equal the baseline in version-upgrade mode, and the candidate in fresh/conffile modes.
- Host orchestrates the server image transition after a guest marker proving the intermediate phase. The old server's generated compose and named volumes remain in the one fixture workdir. A scoped compose override changes only the `netbird-server` image, using an exact numeric candidate tag; Docker operations are limited to this fixture's server service. Recheck the live container's image reference, unchanged mounts, optional Docker Health if present, and same-container management API readiness; do not infer success from a successful `docker compose up` alone. The combined v0.84 server multiplexes relay through management HTTP without a separately listening relay socket, so `/health` can return 503 for zero relay listeners even when the management/client path is available; that endpoint is not a valid hard gate for this fixture. Reject unbootstrapped, malformed, duplicate-key, oversized or unexpected `/api/instance` responses, then recheck the container identity and running state after HTTP. Before and after migration, measure the reference container's live daemon version and overlay IP, and capture/compare its authenticated management peer ID as well as the guest's ID/IP; neither peer may be recreated or reenrolled.
- The guest resumes through its existing read-only 9p share only after host-side server migration succeeds. Its phase markers and per-phase nonces are fixed, non-secret strings; no private state, status dump, setup key, PAT, or management connection string enters Actions logs/artifacts. The final guest measurement happens after the last relay phase, before the final success marker.
- If the upstream old fixture's `config.yaml` or persistent database cannot be consumed by the new server, report an explicit server-migration failure with an allowlisted, secret-free reason even when no final guest result exists. Do not regenerate config, reset the database, create a new setup key, reenroll either peer, or claim a passing upgrade.
- Existing TAP-only network namespace, disposable host gateway, and cleanup remain; no permanent host bridge, leaked Docker tunnel, or persistent secrets.

## Acceptance

- Behavioral tests fail closed on wrong fixture/reference versions, missing/reordered phase markers, absent nonce/transport evidence, changed guest peer ID or IP, missing server health, and failed/partial server migration; the old modes stay green.
- Local Python tests, harness contract, shell syntax, ShellCheck, and diff checks pass. An independent review finds no unresolved Critical/Important issue.
- A GitHub-hosted historical run with before packages commit `3020ccdc87299dd64d2cfdc9a39c8a191b16191c` and PR #31525 reports separate baseline, client-only upgrade, server-only upgrade, P2P, relay, runtime versions, and cleanup for x86_64 and arm64. A failed stage stays FAIL; no build-only or fresh-install control counts as this result. PR #1 remains draft for human review.
