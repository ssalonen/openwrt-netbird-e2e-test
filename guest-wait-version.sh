#!/bin/sh
# Wait for an exact live daemon/CLI version pair after asynchronous service restart.
set -eu
wanted=${1:?candidate version required}
printf '%s' "$wanted" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
attempts=${E2E_VERSION_ATTEMPTS:-20}
case "$attempts" in *[!0-9]*|'') exit 2 ;; esac
[ "$attempts" -ge 1 ] && [ "$attempts" -le 30 ] || exit 2
fw=${E2E_CONFIG_DIR:-/mnt/e2e}
n=0
while [ "$n" -lt "$attempts" ]; do
  n=$((n + 1))
  measured=$(netbird status 2>/dev/null | sh "$fw/guest-status.sh" versions) || measured=''
  [ "$measured" = "$wanted $wanted" ] && exit 0
  [ "$n" -eq "$attempts" ] || sleep 1
done
case "$measured" in
  *[!0-9.' ']*|'') echo 'E2E-CANDIDATE-ACTUAL: unavailable' >&2 ;;
  *) printf 'E2E-CANDIDATE-ACTUAL: %s\n' "$measured" >&2 ;;
esac
exit 1
