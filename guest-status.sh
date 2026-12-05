#!/bin/sh
# Parse only bounded public NetBird status fields; never echo a full status.
set -eu
mode=${1:?usage: guest-status.sh transport IP P2P|Relayed | versions | daemon}
status=$(cat)
case "$mode" in
transport)
  ip=${2:?target overlay IP required}
  kind=${3:?transport required}
  case "$ip" in 100.*.*.*) ;; *) exit 1 ;; esac
  case "$kind" in P2P|Relayed) ;; *) exit 1 ;; esac
  printf '%s\n' "$status" | awk -v target="$ip" -v required="$kind" '
    function finish() {
      if (current_ip == target) {
        matches++
        if (peer_connected && connection == required) valid++
      }
      current_ip=""; peer_connected=0; connection="";
    }
    /^[[:space:]]*Management:[[:space:]]*Connected([[:space:]]|$)/ { management=1 }
    /^[[:space:]]*Signal:[[:space:]]*Connected([[:space:]]|$)/ { signal=1 }
    /^Peers detail:/ { peers=1; next }
    peers && (/^[[:space:]]*Events:/ || /^[[:space:]]*OS:/ || /^[[:space:]]*Daemon version:/) {
      finish(); peers=0
    }
    peers {
      line=$0
      sub(/^[[:space:]]*/, "", line)
      if (line ~ /^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)+:$/) {
        finish()
        next
      }
      if (line ~ /^NetBird IP:[[:space:]]*100\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?[[:space:]]*$/) {
        sub(/^NetBird IP:[[:space:]]*/, "", line)
        sub(/\/[0-9]+[[:space:]]*$/, "", line)
        sub(/[[:space:]]*$/, "", line)
        current_ip=line
      } else if (line ~ /^Status:[[:space:]]*Connected([[:space:]]|$)/) {
        peer_connected=1
      } else if (line ~ /^Connection type:[[:space:]]*(P2P|Relayed)[[:space:]]*$/) {
        sub(/^Connection type:[[:space:]]*/, "", line)
        sub(/[[:space:]]*$/, "", line)
        connection=line
      }
    }
    END { if (peers) finish(); exit !(management && signal && matches == 1 && valid == 1) }
  '
  ;;
versions|daemon)
  count_daemon=$(printf '%s\n' "$status" | grep -c '^[[:space:]]*Daemon version:' || true)
  count_cli=$(printf '%s\n' "$status" | grep -c '^[[:space:]]*CLI version:' || true)
  [ "$count_daemon" -eq 1 ] && [ "$count_cli" -eq 1 ] || exit 1
  daemon=$(printf '%s\n' "$status" | sed -nE 's/^[[:space:]]*Daemon version:[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$/\1/p')
  cli=$(printf '%s\n' "$status" | sed -nE 's/^[[:space:]]*CLI version:[[:space:]]*([0-9]+\.[0-9]+\.[0-9]+)[[:space:]]*$/\1/p')
  [ -n "$daemon" ] && [ -n "$cli" ] || exit 1
  if [ "$mode" = daemon ]; then printf '%s\n' "$daemon"; else printf '%s %s\n' "$daemon" "$cli"; fi
  ;;
*) exit 2 ;;
esac
