#!/usr/bin/env bash
# Host-only checkpoint: leave the old reference enrolled while replacing server.
set -euo pipefail
state=${1:?state directory required}
guest_ip=${2:?baseline guest IP required}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
fail_phase() {
    local reason=$1
    # Only fixed codes leave this process; never expose compose or PAT output.
    case "$reason" in client_phase_timeout|reference_before_invalid|guest_identity_changed|server_transition_failed|reference_after_changed|resume_signal_failed) ;; *) reason=server_transition_failed ;; esac
    if [[ -n ${E2E_RESULT_DIR:-} ]]; then
        mkdir -p "$E2E_RESULT_DIR"
        (umask 022; printf '{"version_upgrade":true,"server_migration":false,"server_migration_reason":"%s"}\n' "$reason" > "$E2E_RESULT_DIR/e2e-result.json")
    fi
    echo "server migration failed: $reason" >&2
    exit 1
}
[[ "$guest_ip" =~ ^100\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ && "$PEER_CONTAINER" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ && "$PEER_OVERLAY_IP" =~ ^100\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || fail_phase reference_before_invalid
[[ "$SERVER_BASELINE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$SERVER_CANDIDATE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -f "$state/baseline-peer-id" ]] || fail_phase reference_before_invalid
ready=0
for ((i=0; i<${SERVER_PHASE_ATTEMPTS:-240}; i++)); do
    if grep -Eq '^UPGRADE-CLIENT-PHASE-READY\r?$' "$state/console.log" 2>/dev/null; then ready=1; break; fi
    if [[ -n ${SERVER_SERIAL_PID:-} ]] && ! kill -0 "$SERVER_SERIAL_PID" 2>/dev/null; then break; fi
    sleep 2
done
((ready)) || fail_phase client_phase_timeout
reference_check() {
    local status version ip
    status=$(docker exec "$PEER_CONTAINER" netbird status 2>/dev/null) || return 1
    version=$(printf '%s\n' "$status" | sed -nE 's/^[[:space:]]*Daemon version:[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$/\1/p')
    ip=$(printf '%s\n' "$status" | sed -nE 's/.*NetBird IP: (100\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    [[ "$version" == "$SERVER_BASELINE_VERSION" && "$ip" == "$PEER_OVERLAY_IP" && "$status" == *'Management: Connected'* && "$status" == *'Signal: Connected'* ]] || return 1
    reference_version=$version
}
reference_check || fail_phase reference_before_invalid
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$PEER_OVERLAY_IP" "$state/reference-peer-id" baseline >/dev/null 2>&1 || fail_phase reference_before_invalid
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$guest_ip" "$state/baseline-peer-id" compare >/dev/null 2>&1 || fail_phase guest_identity_changed
"$root/fixtures/upstream/upgrade-server.sh" "$SERVER_FIXTURE_WORKDIR" "$SERVER_BASELINE_VERSION" "$SERVER_CANDIDATE_VERSION" >/dev/null 2>&1 || fail_phase server_transition_failed
reference_check || fail_phase reference_after_changed
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$PEER_OVERLAY_IP" "$state/reference-peer-id" compare >/dev/null 2>&1 || fail_phase reference_after_changed
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$guest_ip" "$state/baseline-peer-id" compare >/dev/null 2>&1 || fail_phase guest_identity_changed
printf '%s\n' "$reference_version" > "$state/reference-after-version" || fail_phase reference_after_changed
if ! touch "$state/config/continue-server-upgrade"; then
    fail_phase resume_signal_failed
fi
echo 'Server migration and peer continuity verified'
