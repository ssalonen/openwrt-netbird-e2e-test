#!/usr/bin/env bash
# Compatibility entrypoint; scenario and resource ownership live in Python.
set -euo pipefail
exec python3 "$(dirname "$(readlink -f "$0")")/run_e2e.py" "$@"
