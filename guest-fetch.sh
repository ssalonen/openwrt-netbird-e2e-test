#!/bin/sh
# Demand target-peer transport both immediately before and after each nonce fetch.
set -eu
ip=${1:?target peer IP required}
port=${2:?payload port required}
path=${3:?nonce path required}
kind=${4:?P2P or Relayed required}
fw=${E2E_CONFIG_DIR:-/mnt/e2e}
expected=$(cat "$fw/$path")
[ -n "$expected" ] || exit 1
attempts=${E2E_ATTEMPTS:-30}
case "$attempts" in *[!0-9]*|'') exit 2 ;; esac
[ "$attempts" -ge 1 ] && [ "$attempts" -le 30 ] || exit 2
check_transport() {
  netbird status -d 2>/dev/null | sh "$fw/guest-status.sh" transport "$ip" "$kind"
}
n=0
while [ "$n" -lt "$attempts" ]; do
  n=$((n + 1))
  if ! check_transport; then
    # Lazy peers remain Idle until traffic is sent. Discard this separate
    # disposable HTTP response: only the later phase nonce can prove payload.
    timeout 8 wget -T 5 -qO- "http://$ip:$port/warmup-nonce" >/dev/null 2>&1 || true
    if ! check_transport; then sleep 2; continue; fi
  fi
  actual=$(timeout 8 wget -T 5 -qO- "http://$ip:$port/$path" 2>/dev/null || true)
  # A transport change or an unrelated peer's connection invalidates this fetch.
  if check_transport && [ "$actual" = "$expected" ]; then
    printf 'Connection type: %s\n' "$kind"
    exit 0
  fi
  sleep 2
done
final_status=$(netbird status -d 2>/dev/null || true)
if ! printf '%s\n' "$final_status" | grep -Fq 'Management: Connected'; then
  reason=management-not-connected
elif ! printf '%s\n' "$final_status" | grep -Fq 'Signal: Connected'; then
  reason=signal-not-connected
elif ! printf '%s\n' "$final_status" | grep -Fq "NetBird IP: $ip"; then
  reason=target-ip-not-in-status
elif ! printf '%s\n' "$final_status" | grep -Fq "Connection type: $kind"; then
  reason=required-transport-not-in-status
elif ! check_transport; then
  reason=target-transport-parser-rejected
else
  reason=payload-unavailable-or-transport-changed
fi
printf 'E2E-FETCH-DIAG: %s\n' "$reason" >&2
echo "FAIL: $kind target-peer transport or $path payload mismatch" >&2
exit 1
