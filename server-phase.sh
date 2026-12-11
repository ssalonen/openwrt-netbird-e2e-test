#!/usr/bin/env bash
# Host-only checkpoint: leave the old reference enrolled while replacing server.
set -euo pipefail
phase_mode=transition
if [[ ${1:-} == --verify-final ]]; then
    phase_mode=final
    shift
fi
state=${1:?state directory required}
guest_ip=${2:?baseline guest IP required}
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
fail_phase() {
    local reason=$1
    local stage=${2:-}
    # Only fixed codes leave this process; never expose compose or PAT output.
    case "$reason" in client_phase_timeout|client_guest_failure|client_collector_exit|client_phase_invalid|reference_before_invalid|guest_identity_changed|server_transition_failed|reference_after_changed|reference_final_changed|resume_signal_failed) ;; *) reason=server_transition_failed ;; esac
    if [[ -n ${E2E_RESULT_DIR:-} ]]; then
        mkdir -p "$E2E_RESULT_DIR"
        (umask 022; printf '{"version_upgrade":true,"server_migration":false,"server_migration_reason":"%s"}\n' "$reason" > "$E2E_RESULT_DIR/e2e-result.json")
    fi
    if [[ -n "$stage" ]]; then
        echo "server migration failed: $reason (stage: $stage)" >&2
    else
        echo "server migration failed: $reason" >&2
    fi
    exit 1
}
[[ "$guest_ip" =~ ^100\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ && "$PEER_CONTAINER" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ && "$PEER_OVERLAY_IP" =~ ^100\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || fail_phase reference_before_invalid
[[ "$SERVER_BASELINE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$SERVER_CANDIDATE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail_phase reference_before_invalid
if [[ "$phase_mode" == final ]]; then
    [[ -f "$state/baseline-peer-id" ]] || fail_phase guest_identity_changed
else
    [[ -f "$state/baseline-peer-id" ]] || fail_phase reference_before_invalid
fi
reference_check() {
    local status version ip
    status=$(docker exec "$PEER_CONTAINER" netbird status 2>/dev/null) || return 1
    version=$(printf '%s\n' "$status" | sed -nE 's/^[[:space:]]*Daemon version:[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$/\1/p')
    ip=$(printf '%s\n' "$status" | sed -nE 's/.*NetBird IP: (100\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p')
    [[ "$version" == "$SERVER_BASELINE_VERSION" && "$ip" == "$PEER_OVERLAY_IP" && "$status" == *'Management: Connected'* && "$status" == *'Signal: Connected'* ]] || return 1
    reference_version=$version
}
if [[ "$phase_mode" == final ]]; then
    [[ -s "$state/reference-after-version" && -f "$state/reference-peer-id" ]] || fail_phase reference_final_changed
    reference_check || fail_phase reference_final_changed
    [[ "$reference_version" == "$(<"$state/reference-after-version")" ]] || fail_phase reference_final_changed
    python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$guest_ip" "$state/baseline-peer-id" compare >/dev/null 2>&1 || fail_phase guest_identity_changed
    python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$PEER_OVERLAY_IP" "$state/reference-peer-id" compare >/dev/null 2>&1 || fail_phase reference_final_changed
    printf '%s\n' "$reference_version"
    exit 0
fi
ready=0
serial_exited=0
for ((i=0; i<${SERVER_PHASE_ATTEMPTS:-240}; i++)); do
    if python3 "$root/guest-failure.py" --has-client-ready "$state/console.log" >/dev/null 2>&1; then ready=1; break; fi
    if [[ -n ${SERVER_SERIAL_PID:-} ]] && ! kill -0 "$SERVER_SERIAL_PID" 2>/dev/null; then serial_exited=1; break; fi
    sleep 2
done
if (( !ready && serial_exited )); then
    if python3 "$root/guest-failure.py" --has-failure "$state/console.log" >/dev/null 2>&1; then
        fail_phase client_guest_failure
    fi
    fail_phase client_collector_exit
fi
((ready)) || fail_phase client_phase_timeout
python3 "$root/guest-failure.py" --verify-client-prefix "$state/console.log" "$SERVER_BASELINE_VERSION" "$SERVER_CANDIDATE_VERSION" >/dev/null 2>&1 || fail_phase client_phase_invalid
reference_check || fail_phase reference_before_invalid
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$PEER_OVERLAY_IP" "$state/reference-peer-id" baseline >/dev/null 2>&1 || fail_phase reference_before_invalid
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$guest_ip" "$state/baseline-peer-id" compare >/dev/null 2>&1 || fail_phase guest_identity_changed
stage_file="$state/server-transition-stage"
rm -f -- "$stage_file" || fail_phase server_transition_failed
if ! "$root/fixtures/upstream/upgrade-server.sh" "$SERVER_FIXTURE_WORKDIR" "$SERVER_BASELINE_VERSION" "$SERVER_CANDIDATE_VERSION" "$stage_file" >/dev/null 2>&1; then
    stage=''
    if [[ -f "$stage_file" && ! -L "$stage_file" && $(stat -c %s -- "$stage_file" 2>/dev/null) -le 32 ]]; then
        # Compare bytes, not command substitution (which silently strips NUL).
        for allowed in preflight compose_before inspect_before override_write compose_after config_invariant recreate verify_health verify_health_no_container verify_health_inspect_failed verify_health_image_mismatch verify_health_mounts_changed verify_health_not_running verify_health_unhealthy verify_health_http_curl_failed verify_health_http_503 verify_health_503_no_listener verify_health_503_selfdial verify_health_http_status verify_health_network_invalid verify_health_malformed_json; do
            if cmp -s -- "$stage_file" <(printf '%s\n' "$allowed"); then stage=$allowed; break; fi
        done
    fi
    fail_phase server_transition_failed "$stage"
fi
reference_check || fail_phase reference_after_changed
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$PEER_OVERLAY_IP" "$state/reference-peer-id" compare >/dev/null 2>&1 || fail_phase reference_after_changed
python3 "$root/peer-identity.py" "$NB_MANAGEMENT_URL" "$FIXTURE_PAT" "$guest_ip" "$state/baseline-peer-id" compare >/dev/null 2>&1 || fail_phase guest_identity_changed
printf '%s\n' "$reference_version" > "$state/reference-after-version" || fail_phase reference_after_changed
if ! touch "$state/config/continue-server-upgrade"; then
    fail_phase resume_signal_failed
fi
echo 'Server migration and peer continuity verified'
