#!/bin/sh
# Distinct in-place version upgrade; invoked by guest-e2e.sh on each boot.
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
package_is() { apk info -v netbird | grep -Fxq "netbird-$1-r$2"; }
daemon_is() { netbird status | grep -Eq "^[[:space:]]*Daemon version:[[:space:]]*$1([[:space:]]|$)"; }
cli_is() { netbird version | grep -Fq "$1"; }
state_exists() { [ -s "$state/default.json" ] && [ -e "$state/profiles.v1" ]; }
get_ip() {
  netbird status | sed -nE 's/.*NetBird IP: (100\.[0-9]+\.[0-9]+\.[0-9]+).*/\1/p' | sed -n '1p'
}
connected() {
  kind=$1
  n=0
  while [ "$n" -lt 60 ]; do
    status=$(netbird status -d 2>/dev/null || true)
    if printf '%s\n' "$status" | grep -Fq 'Management: Connected' &&
       printf '%s\n' "$status" | grep -Fq 'Signal: Connected' &&
       printf '%s\n' "$status" | grep -Fq "Connection type: $kind"; then
      printf 'Connection type: %s\n' "$kind"
      return 0
    fi
    n=$((n + 1)); sleep 2
  done
  fail "$kind overlay connection unavailable"
}
fetch() {
  path=$1
  expected=$(cat "$fw/$path")
  n=0
  while [ "$n" -lt 30 ]; do
    actual=$(timeout 8 wget -T 5 -qO- "http://$peer_ip:$port/$path" 2>/dev/null || true)
    if [ "$actual" = "$expected" ]; then return 0; fi
    n=$((n + 1)); sleep 2
  done
  fail "$path overlay payload mismatch"
}
check_ip() { [ "$(get_ip)" = "$(cat "$checkpoint")" ] || fail 'NetBird IP changed'; }
if [ ! -e "$checkpoint" ]; then
  package_is "$base" "$(cat "$fw/baseline-release")" || fail 'baseline APK not installed'
  /etc/init.d/netbird start
  setup_key=$(cat "$fw/setup-key")
  netbird up --setup-key "$setup_key" --management-url "$url"
  unset setup_key
  n=0
  while ! state_exists && [ "$n" -lt 30 ]; do n=$((n + 1)); sleep 2; done
  state_exists || fail 'baseline NB_STATE_DIR lacks default.json or profiles.v1'
  if ! daemon_is "$base" || ! cli_is "$base"; then fail 'baseline daemon/CLI version mismatch'; fi
  baseline_ip=$(get_ip)
  case "$baseline_ip" in 100.*.*.*) ;; *) fail 'baseline overlay IP missing' ;; esac
  printf '%s\n' "$baseline_ip" > "$checkpoint"
  echo "E2E-BASELINE-IP: $baseline_ip"
  echo "E2E-BASELINE-VERSION: $base"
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
    if grep -Eiq 'no space left|out of space' /tmp/upgrade-apk.log; then
      fail 'out of space during in-place APK upgrade'
    fi
    fail 'in-place APK upgrade transaction failed'
  fi
  package_is "$candidate" "$release" || fail 'candidate APK not installed'
  state_exists || fail 'state files missing after APK upgrade'
  echo UPGRADE-IN-PLACE-PASS
  /etc/init.d/netbird restart
  if ! daemon_is "$candidate" || ! cli_is "$candidate"; then fail 'candidate daemon/CLI version mismatch'; fi
  check_ip
  echo UPGRADE-IP-PASS
  echo UPGRADE-STATE-PASS
  timeout 20 netbird down
  netbird up --management-url "$url"
  daemon_is "$candidate" || fail 'candidate daemon unavailable after keyless up'
  check_ip
  echo UPGRADE-KEYLESS-PASS
  fetch upgrade-p2p-nonce
  connected P2P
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
state_exists || fail 'state files missing on same-disk reboot'
/etc/init.d/netbird start
netbird up --management-url "$url"
if ! daemon_is "$candidate" || ! cli_is "$candidate"; then fail 'candidate daemon/CLI version wrong after reboot'; fi
check_ip
echo UPGRADE-REBOOT-PASS
timeout 20 netbird down
/etc/init.d/netbird stop
rm -f /var/run/netbird.sock
NB_STATE_DIR="$state" NB_DISABLE_SSH_CONFIG=1 \
  NB_DNS_STATE_FILE=/var/lib/netbird/state.json NB_FORCE_RELAY=true \
  /usr/bin/netbird service run >/tmp/netbird-relay.log 2>&1 &
n=0
while ! timeout 3 netbird status --check live >/dev/null 2>&1 && [ "$n" -lt 20 ]; do n=$((n + 1)); sleep 1; done
timeout 3 netbird status --check live >/dev/null 2>&1 || fail 'forced-relay daemon failed to start'
netbird up --management-url "$url"
fetch upgrade-relay-nonce
connected Relayed
check_ip
state_exists || fail 'state files lost in forced-relay phase'
echo UPGRADE-RELAY-PASS
echo 'E2E-GUEST-VERSION: '"$candidate"
echo VERSION-UPGRADE-PASS
echo RELAY-OVERLAY-PASS
