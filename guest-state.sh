#!/bin/sh
# Private-only, same-disk continuity checkpoint; never print config or key.
set -eu
phase=${1:?snapshot or verify required}
checkpoint=${2:?private checkpoint path required}
state=${E2E_STATE_DIR:-/root/.config/netbird}
fail() { echo 'FAIL: NetBird state/profile continuity invalid' >&2; exit 1; }
[ -s "$state/default.json" ] && [ ! -L "$state/default.json" ] || fail
if [ -e "$state/profiles.v1" ] || [ -L "$state/profiles.v1" ]; then
  [ -d "$state/profiles.v1" ] && [ ! -L "$state/profiles.v1" ] || fail
fi
[ "$phase" != verify-migrated ] || [ -d "$state/profiles.v1" ] || fail
# An empty profiles.v1 directory is valid for a default-only profile. Validate
# every stored profile/migration JSON if present, without logging its contents.
for file in "$state/profiles.v1"/*.json "$state/profiles.v1/.migrated"; do
  [ -e "$file" ] || continue
  [ -f "$file" ] && [ ! -L "$file" ] && [ -s "$file" ] || fail
  jsonfilter -i "$file" -e '@' >/dev/null 2>&1 || fail
done
private=$(jsonfilter -i "$state/default.json" -e '@.PrivateKey' 2>/dev/null) || fail
scheme=$(jsonfilter -i "$state/default.json" -e '@.ManagementURL.Scheme' 2>/dev/null) || fail
host=$(jsonfilter -i "$state/default.json" -e '@.ManagementURL.Host' 2>/dev/null) || fail
case "$private" in ''|*[!A-Za-z0-9+/=]*) fail ;; esac
case "$scheme" in http|https) ;; *) fail ;; esac
[ -n "$host" ] || fail
# The private key never leaves this process; only a high-entropy digest is
# stored on the disposable guest disk and never sent to console/artifacts.
key_digest=$(printf '%s' "$private" | sha256sum | cut -d' ' -f1)
unset private
url_digest=$(printf '%s|%s' "$scheme" "$host" | sha256sum | cut -d' ' -f1)
if [ -d "$state/profiles.v1" ]; then
  # shellcheck disable=SC2012 # One fixed path; the BusyBox guest has no stat applet.
  profile_inode=$(ls -id "$state/profiles.v1" | awk '{print $1}')
else
  profile_inode=absent
fi
proof="$key_digest $url_digest $profile_inode"
case "$phase" in
snapshot)
  [ ! -e "$checkpoint" ] || fail
  umask 077
  printf '%s\n' "$proof" > "$checkpoint"
  ;;
verify|verify-migrated)
  [ -s "$checkpoint" ] && [ ! -L "$checkpoint" ] || fail
  read -r saved_key saved_url saved_inode < "$checkpoint"
  [ "$key_digest" = "$saved_key" ] && [ "$url_digest" = "$saved_url" ] || fail
  if [ "$saved_inode" = absent ]; then
    if [ "$phase" = verify-migrated ]; then
      [ "$profile_inode" != absent ] || fail
      migrated="$checkpoint.profile-inode"
      if [ -e "$migrated" ]; then
        [ ! -L "$migrated" ] && [ "$(cat "$migrated")" = "$profile_inode" ] || fail
      else
        umask 077
        printf '%s\n' "$profile_inode" > "$migrated"
      fi
    fi
  else
    [ "$profile_inode" = "$saved_inode" ] || fail
  fi
  ;;
*) exit 2 ;;
esac
