#!/bin/sh
# Query the actual installed APK database; apk info -v has variable display formats.
set -eu
version=${1:?version required}
release=${2:?release required}
printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || exit 2
printf '%s' "$release" | grep -Eq '^[0-9]+$' || exit 2
db=${E2E_APK_DB:-/lib/apk/db/installed}
[ -s "$db" ] || exit 1
awk -v wanted="$version-r$release" '
  /^P:/ { name=substr($0, 3); if (name == "netbird") found++ }
  name == "netbird" && /^V:/ { if (substr($0, 3) == wanted) matched++ }
  /^$/ { name="" }
  END { exit !(found == 1 && matched == 1) }
' "$db"
