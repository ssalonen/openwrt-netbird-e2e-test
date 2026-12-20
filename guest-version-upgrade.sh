#!/bin/sh
# Legacy standalone version-upgrade scenario retained for negative contract tests; not installed in the guest.
set -eu
fw=/mnt/e2e
state=/root/.config/netbird
checkpoint=/root/e2e-version-upgrade-checkpoint
url=$(cat "$fw/management-url")
peer_ip=$(cat "$fw/peer-ip")
port=$(cat "$fw/payload-port")
base=$(cat "$fw/baseline-version")
candidate=$(cat "$fw/candidate-version")
release=$(cat "$fw/candidate-release")
fail() { echo "FAIL: $1" >&2; exit 1; }
package_is() { sh "$fw/guest-package.sh" "$1" "$2"; }
versions_are() {
  measured=$(netbird status | sh "$fw/guest-status.sh" versions) || return 1
  [ "$measured" = "$1 $1" ]
}
state_exists() { [ -s "$state/default.json" ]; }
state_verify() { sh "$fw/guest-state.sh" "${1:-verify}" "$checkpoint.state"; }
get_ip() {
  netbird status | sed -nE 's/.*NetBird IP: (100\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | sed -n '1p'
}

check_ip() { [ "$(get_ip)" = "$(cat "$checkpoint")" ] || fail 'NetBird IP changed'; }
if [ ! -e "$checkpoint" ]; then
  echo 'UPGRADE-STAGE: baseline-package'
  package_is "$base" "$(cat "$fw/baseline-release")" || fail 'baseline APK not installed'
  echo 'UPGRADE-STAGE: baseline-service'
  /etc/init.d/netbird start
  echo 'UPGRADE-STAGE: baseline-enrollment'
  setup_key=$(cat "$fw/setup-key")
  netbird up --setup-key "$setup_key" --management-url "$url"
  unset setup_key
  echo 'UPGRADE-STAGE: baseline-state'
  n=0
  while ! state_exists && [ "$n" -lt 30 ]; do n=$((n + 1)); sleep 2; done
  state_exists || fail 'baseline NB_STATE_DIR lacks default.json'
  baseline_versions=$(netbird status | sh "$fw/guest-status.sh" versions) || fail 'baseline daemon/CLI version unavailable'
  [ "$baseline_versions" = "$base $base" ] || fail 'baseline daemon/CLI version mismatch'
  baseline_measured=${baseline_versions%% *}
  sh "$fw/guest-state.sh" snapshot "$checkpoint.state" || fail 'baseline state invalid'
  baseline_ip=$(get_ip)
  case "$baseline_ip" in 100.*.*.*) ;; *) fail 'baseline overlay IP missing' ;; esac
  printf '%s\n' "$baseline_ip" > "$checkpoint"
  echo "E2E-BASELINE-IP: $baseline_ip"
  echo "E2E-BASELINE-VERSION: $baseline_measured"
  echo 'UPGRADE-STAGE: baseline-p2p'
  sh "$fw/guest-fetch.sh" "$peer_ip" "$port" p2p-nonce P2P || fail 'baseline P2P transfer not established'
  echo UPGRADE-BASELINE-P2P-PASS
  echo UPGRADE-BASELINE-READY
  n=0
  while [ ! -e "$fw/continue-upgrade" ] && [ "$n" -lt 90 ]; do n=$((n + 1)); sleep 2; done
  [ -e "$fw/continue-upgrade" ] || fail 'host baseline peer identity checkpoint timed out'
  [ ! -e "$fw/setup-key" ] || fail 'setup key was not removed before upgrade'
  [ -s "$fw/upgrade-netbird.apk" ] || fail 'candidate APK unavailable'
  available=$(df -k / | awk 'END {print $4}')
  [ "$available" -ge 50000 ] || fail 'insufficient guest disk space before APK upgrade'
  # Keep the enrolled baseline installed and its daemon live during apk add.
  if ! apk add --allow-untrusted "$fw/upgrade-netbird.apk" > /tmp/upgrade-apk.log 2>&1; then
    sh "$fw/guest-apk-error.sh" /tmp/upgrade-apk.log >&2
    if grep -Eiq 'no space left|out of space' /tmp/upgrade-apk.log; then
      fail 'out of space during in-place APK upgrade'
    fi
    fail 'in-place APK upgrade transaction failed'
  fi
  package_is "$candidate" "$release" || fail 'candidate APK not installed'
  state_verify || fail 'state invalid after APK upgrade'
  echo UPGRADE-IN-PLACE-PASS
  /etc/init.d/netbird restart
  sh "$fw/guest-wait-version.sh" "$candidate" || fail 'candidate daemon/CLI version mismatch'
  state_verify verify-migrated || fail 'state invalid after restart'
  check_ip
  echo UPGRADE-IP-PASS
  echo UPGRADE-STATE-PASS
  timeout 20 netbird down
  netbird up --management-url "$url"
  versions_are "$candidate" || fail 'candidate daemon/CLI unavailable after keyless up'
  check_ip
  echo UPGRADE-KEYLESS-PASS
  sh "$fw/guest-fetch.sh" "$peer_ip" "$port" upgrade-p2p-nonce P2P
  state_verify verify-migrated || fail 'state invalid after P2P transfer'
  echo UPGRADE-P2P-PASS
  echo P2P-OVERLAY-PASS
  touch /root/e2e-upgrade-rebooting
  sync
  reboot
  exit 0
fi
[ -e /root/e2e-upgrade-rebooting ] || fail 'reboot checkpoint missing'
[ ! -e "$fw/setup-key" ] || fail 'setup key reappeared after reboot'
package_is "$candidate" "$release" || fail 'candidate APK not retained across reboot'
state_verify verify-migrated || fail 'state invalid on same-disk reboot'
/etc/init.d/netbird start
netbird up --management-url "$url"
versions_are "$candidate" || fail 'candidate daemon/CLI version wrong after reboot'
check_ip
echo UPGRADE-REBOOT-PASS
start_forced_relay() {
  timeout 20 netbird down
  /etc/init.d/netbird stop
  rm -f /var/run/netbird.sock
  NB_STATE_DIR="$state" NB_DISABLE_SSH_CONFIG=1 \
    NB_DNS_STATE_FILE=/var/lib/netbird/state.json NB_FORCE_RELAY=true \
    /usr/bin/netbird service run >/tmp/netbird-relay.log 2>&1 &
  relay_pid=$!
  n=0
  while ! timeout 3 netbird status --check live >/dev/null 2>&1 && [ "$n" -lt 20 ]; do n=$((n + 1)); sleep 1; done
  timeout 3 netbird status --check live >/dev/null 2>&1 || fail 'forced-relay daemon failed to start'
  netbird up --management-url "$url"
}
# The first relay proof still runs against the old server.
start_forced_relay
sh "$fw/guest-fetch.sh" "$peer_ip" "$port" upgrade-relay-nonce Relayed || fail 'intermediate relay payload or transport invalid'
check_ip
state_verify verify-migrated || fail 'state invalid in forced-relay phase'
versions_are "$candidate" || fail 'intermediate daemon/CLI version mismatch'
client_status=$(netbird status -d) || fail 'intermediate live daemon status unavailable'
client_measured=$(printf '%s\n' "$client_status" | sh "$fw/guest-status.sh" daemon) || fail 'intermediate live daemon version unavailable'
[ "$client_measured" = "$candidate" ] || fail 'intermediate live daemon version mismatch'
echo "E2E-CLIENT-VERSION: $client_measured"
echo UPGRADE-RELAY-PASS
echo UPGRADE-CLIENT-PHASE-READY
n=0
while [ ! -e "$fw/continue-server-upgrade" ] && [ "$n" -lt 90 ]; do n=$((n + 1)); sleep 2; done
[ -e "$fw/continue-server-upgrade" ] || fail 'host server migration checkpoint timed out'
# Drop the forced daemon before restarting the normal unforced service.
timeout 20 netbird down
kill "$relay_pid" 2>/dev/null || true
wait "$relay_pid" 2>/dev/null || true
rm -f /var/run/netbird.sock
/etc/init.d/netbird restart
sh "$fw/guest-wait-version.sh" "$candidate" || fail 'final unforced daemon/CLI version mismatch'
netbird up --management-url "$url"
check_ip
state_verify verify-migrated || fail 'state invalid after server upgrade'
sh "$fw/guest-fetch.sh" "$peer_ip" "$port" server-p2p-nonce P2P || fail 'final P2P payload or transport invalid'
check_ip
state_verify verify-migrated || fail 'state invalid after final P2P transfer'
echo UPGRADE-SERVER-P2P-PASS
start_forced_relay
sh "$fw/guest-fetch.sh" "$peer_ip" "$port" server-relay-nonce Relayed || fail 'final relay payload or transport invalid'
check_ip
state_verify verify-migrated || fail 'state invalid after final relay transfer'
echo UPGRADE-SERVER-RELAY-PASS
final_status=$(netbird status -d) || fail 'final live daemon status unavailable'
final_versions=$(printf '%s\n' "$final_status" | sh "$fw/guest-status.sh" versions) || fail 'final live daemon/CLI versions invalid'
[ "$final_versions" = "$candidate $candidate" ] || fail 'final daemon/CLI version differs from candidate'
final_version=$(printf '%s\n' "$final_status" | sh "$fw/guest-status.sh" daemon) || fail 'final daemon version unavailable'
echo "E2E-GUEST-VERSION: $final_version"
echo VERSION-UPGRADE-PASS
echo RELAY-OVERLAY-PASS
