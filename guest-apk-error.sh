#!/bin/sh
# Emit only short allowlisted APK error categories; redact sensitive lines.
set -eu
log=${1:?APK log required}
[ -f "$log" ] || exit 1
awk '
  BEGIN { count=0 }
  count < 8 && tolower($0) ~ /error:|failed|unable|dependency|not found|signature|no space|out of space|unsatisfiable|could not|missing/ {
    line=$0
    low=tolower(line)
    if (low ~ /authorization|bearer|token|password|private|secret|setup.?key|nbp_|nbsk_|https?:\/\/[^[:space:]]*@/) {
      line="apk error: [redacted sensitive detail]"
    }
    gsub(/[[:cntrl:]]/, " ", line)
    print substr(line, 1, 160)
    count++
  }
  END { if (count == 0) print "apk error: no safe diagnostic lines" }
' "$log"
