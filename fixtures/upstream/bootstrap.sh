#!/usr/bin/env bash
# Bootstrap a disposable upstream embedded-IdP instance and emit a two-use key.
set -euo pipefail
umask 077

netbird_url=${NETBIRD_URL:?set NETBIRD_URL, e.g. http://127.0.0.1}
state=${1:?usage: bootstrap.sh STATE_DIR}
mkdir -p "$state"

for _ in $(seq 1 60); do
  curl -q -fsS "$netbird_url/api/instance" >"$state/instance.json" && break
  sleep 1
done
python3 - "$state/instance.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))['setup_required'] is True
PY
# Keep generated bootstrap credentials out of argv and inherited environments.
openssl rand -base64 36 | tr -d '\n' | python3 -c '
import json,sys
password=sys.stdin.read()
assert password
print(json.dumps({"email":"ci@example.invalid","name":"CI bootstrap","password":password,"create_pat":True,"pat_expire_in":1}))
' >"$state/setup-request.json"
curl -q -fsS -X POST "$netbird_url/api/setup" -H 'Content-Type: application/json' --data @"$state/setup-request.json" >"$state/setup.json"
python3 - "$state/setup.json" "$state/pat" "$state/pat-curl.conf" <<'PY'
import json,pathlib,re,sys
pat=json.load(open(sys.argv[1])).get('personal_access_token','')
assert isinstance(pat,str) and re.fullmatch(r'nbp_[A-Za-z0-9_-]+',pat)
pathlib.Path(sys.argv[2]).write_text(pat)
pathlib.Path(sys.argv[3]).write_text('header = "Authorization: Token '+pat+'"\n')
PY
curl -q -fsS -X POST "$netbird_url/api/setup-keys" --config "$state/pat-curl.conf" -H 'Content-Type: application/json' --data '{"name":"ci-e2e","type":"reusable","expires_in":86400,"auto_groups":[],"usage_limit":2,"ephemeral":true,"allow_extra_dns_labels":false}' >"$state/setup-key.json"
python3 - "$state/setup-key.json" "$state/setup-key" <<'PY'
import json,pathlib,sys
data=json.load(open(sys.argv[1])); assert data['type']=='reusable' and data['usage_limit']==2 and data['key']
pathlib.Path(sys.argv[2]).write_text(data['key'])
PY
