#!/usr/bin/env bash
# Migrate only the owned combined-server service; never regenerate fixture state.
set -euo pipefail
work=${1:?usage: upgrade-server.sh WORKDIR OLD_VERSION NEW_VERSION}
old=${2:?old version required}
new=${3:?new version required}
diagnostic=${4:-}
stage=preflight
# Only this fixed code crosses the fixture/host boundary; Docker output stays private.
# shellcheck disable=SC2329 # EXIT trap invokes this function indirectly.
on_exit() {
    local status=$?
    if [[ -n "$diagnostic" && $status -ne 0 ]]; then
        (umask 077; printf '%s\n' "$stage" > "$diagnostic") || :
    fi
    if [[ -n ${tmp:-} ]]; then rm -rf -- "$tmp"; fi
}
trap on_exit EXIT
[[ "$work" == /* && "$work" == */nbfixture-* && "$work" != *'/../'* ]] || { echo 'invalid fixture workdir' >&2; exit 2; }
[[ "$old" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$old" != "$new" ]] || { echo 'invalid server versions' >&2; exit 2; }
[[ -f "$work/owner-marker" && $(<"$work/owner-marker") == "$work" && -f "$work/docker-compose.yml" && -f "$work/compose.ci.yml" && -f "$work/config.yaml" ]] || { echo 'unowned or incomplete fixture' >&2; exit 1; }
work=$(cd -- "$work" && pwd -P)
umask 077
base=(compose -f "$work/docker-compose.yml" -f "$work/compose.ci.yml")
override="$work/compose.upgrade.yml"
[[ ! -e "$override" ]] || { echo 'server override already exists' >&2; exit 1; }
tmp=$(mktemp -d "$work/.server-check.XXXXXXXX")
# Compose's merged config is checked before invoking any state-changing operation.
stage=compose_before
docker "${base[@]}" config --format json > "$tmp/before.json" 2>/dev/null
docker "${base[@]}" ps -q netbird-server > "$tmp/old-container" 2>/dev/null
[[ -s "$tmp/old-container" ]] || { echo 'server container missing' >&2; exit 1; }
stage=inspect_before
docker inspect -f '{{json .}}' "$(<"$tmp/old-container")" > "$tmp/old-inspect.json" 2>/dev/null
stage=override_write
cat > "$override" <<EOF
services:
  netbird-server:
    image: netbirdio/netbird-server:$new
EOF
full=("${base[@]}" -f "$override")
stage=compose_after
docker "${full[@]}" config --format json > "$tmp/after.json" 2>/dev/null
stage=config_invariant
python3 - "$tmp/before.json" "$tmp/after.json" "$tmp/old-inspect.json" "$old" "$new" "$work/config.yaml" <<'PY'
import json, sys
before, after, live = (json.load(open(p)) for p in sys.argv[1:4])
old, new, config = sys.argv[4:]
a, b = before['services']['netbird-server'], after['services']['netbird-server']
if a.get('image') != 'netbirdio/netbird-server:' + old or b.get('image') != 'netbirdio/netbird-server:' + new:
    sys.exit('server compose image mismatch')
if set(before['services']) != set(after['services']) or any(before['services'][k] != after['services'][k] for k in before['services'] if k != 'netbird-server'):
    sys.exit('other compose services changed')
a = dict(a); b = dict(b)
a.pop('image'); b.pop('image')
if a != b:
    sys.exit('server compose settings changed')
mounts = before['services']['netbird-server'].get('volumes', [])
if not any(m.get('type') == 'volume' and m.get('target') == '/var/lib/netbird' for m in mounts) or not any(m.get('type') == 'bind' and m.get('source') == config and m.get('target') == '/etc/netbird/config.yaml' for m in mounts):
    sys.exit('expected server data and config mounts missing')
if live['Config']['Image'] != 'netbirdio/netbird-server:' + old or not live['State']['Running']:
    sys.exit('old server image or state mismatch')
PY
stage=recreate
docker "${full[@]}" up -d --no-deps --force-recreate netbird-server >/dev/null 2>/dev/null
stage=verify_health
for ((i=0; i<${SERVER_HEALTH_ATTEMPTS:-60}; i++)); do
    stage=verify_health
    docker "${full[@]}" ps -q netbird-server > "$tmp/new-container" 2>/dev/null
    if [[ ! -s "$tmp/new-container" ]]; then
        stage=verify_health_no_container
    elif ! docker inspect -f '{{json .}}' "$(<"$tmp/new-container")" > "$tmp/new-inspect.json" 2>/dev/null; then
        stage=verify_health_inspect_failed
    else
        if python3 - "$tmp/old-inspect.json" "$tmp/new-inspect.json" "$new" "$work/config.yaml" "$tmp/new-container" > "$tmp/health-target" 2>/dev/null <<'PY'
import ipaddress, json, re, sys
try:
    old, new = (json.load(open(p)) for p in sys.argv[1:3])
    version, config, ps_file = sys.argv[3:]
    ps_id = open(ps_file).read().strip()
    if not re.fullmatch(r'[0-9a-f]{64}', ps_id) or new['Id'] != ps_id:
        sys.exit(18)
    if new['Config']['Image'] != 'netbirdio/netbird-server:' + version:
        sys.exit(11)
    def mounts(container):
        return sorted((m['Type'], m.get('Name') if m['Type'] == 'volume' else m.get('Source'), m['Destination']) for m in container['Mounts'])
    if mounts(old) != mounts(new) or ('bind', config, '/etc/netbird/config.yaml') not in mounts(new) or not any(m[0] == 'volume' and m[2] == '/var/lib/netbird' for m in mounts(new)):
        sys.exit(12)
    if not new['State']['Running']:
        sys.exit(13)
    health = new['State'].get('Health')
    if health is not None and health['Status'] != 'healthy':
        sys.exit(14)
    # This fixture uses the upstream generator's quoted, server-level address.
    # Reject unexpected config rather than probing a guessed or public port.
    lines = open(config).read().splitlines()
    server = False
    addresses = []
    for line in lines:
        if line == 'server:':
            server = True
        elif line and not line.startswith((' ', '#')):
            server = False
        if server and line.startswith('  healthcheckAddress:'):
            match = re.fullmatch(r'  healthcheckAddress: "(:[0-9]{1,5})"', line)
            if not match:
                sys.exit(17)
            addresses.append(match.group(1)[1:])
    if len(addresses) != 1 or not 1 <= int(addresses[0]) <= 65535:
        sys.exit(17)
    networks = new['NetworkSettings']['Networks']
    if len(networks) != 1:
        sys.exit(17)
    attachment = next(iter(networks.values()))
    network_id = attachment['NetworkID']
    endpoint_id = attachment['EndpointID']
    if not re.fullmatch(r'[0-9a-f]{64}', network_id) or not re.fullmatch(r'[0-9a-f]{64}', endpoint_id):
        sys.exit(18)
    ip = ipaddress.IPv4Address(attachment['IPAddress'])
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        sys.exit(17)
    print(ip, addresses[0], network_id, ps_id, endpoint_id)
except (ValueError, KeyError, TypeError, AttributeError, IndexError):
    sys.exit(17)
PY
        then
            read -r health_ip health_port network_id container_id endpoint_id < "$tmp/health-target"
            if ! docker network inspect -f '{{json .}}' "$network_id" > "$tmp/network.json" 2>/dev/null; then
                stage=verify_health_inspect_failed
            elif ! python3 - "$tmp/network.json" "$network_id" "$health_ip" "$container_id" "$endpoint_id" 2>/dev/null <<'PY'
import ipaddress, json, sys
try:
    network = json.load(open(sys.argv[1]))
    ip = ipaddress.IPv4Address(sys.argv[3])
    endpoint = network['Containers'][sys.argv[4]]
    assigned = ipaddress.IPv4Interface(endpoint['IPv4Address'])
    if (network['Id'] != sys.argv[2] or network['Driver'] != 'bridge' or
            endpoint['EndpointID'] != sys.argv[5] or assigned.ip != ip or
            not any(assigned.network == ipaddress.IPv4Network(entry['Subnet'])
                    for entry in network['IPAM']['Config'])):
        sys.exit(1)
except (ValueError, KeyError, TypeError, IndexError):
    sys.exit(1)
PY
            then
                stage=verify_health_network_invalid
            else
                # No host publication: query the validated new container's bridge IP.
                # Never include response body, URL or curl diagnostics in output.
                stage=verify_health_http_curl_failed
                # Private 4 KiB ceiling, including responses without Content-Length.
                # The per-attempt file is under the EXIT-trapped 0700 directory.
                rm -f -- "$tmp/health-body"
                if health_code=$(curl -q --silent --noproxy '*' --connect-timeout 2 --max-time 3 \
                    --max-filesize 4096 --output "$tmp/health-body" --write-out '%{http_code}' \
                    "http://${health_ip}:${health_port}/health" 2>/dev/null); then
                    if [[ "$health_code" == 200 ]]; then
                        # Recheck ownership and running state after the HTTP round trip.
                        if ! docker "${full[@]}" ps -q netbird-server > "$tmp/post-container" 2>/dev/null ||
                           ! docker inspect -f '{{json .}}' "$container_id" > "$tmp/post-inspect.json" 2>/dev/null; then
                            stage=verify_health_inspect_failed
                        elif python3 - "$tmp/new-container" "$tmp/post-container" "$tmp/new-inspect.json" "$tmp/post-inspect.json" 2>/dev/null <<'PY'
import json, sys
try:
    before_ps, after_ps = (open(p).read().strip() for p in sys.argv[1:3])
    before, after = (json.load(open(p)) for p in sys.argv[3:5])
    if (before_ps != after_ps or after['Id'] != before_ps or
            not after['State']['Running'] or
            (after['State'].get('Health') is not None and after['State']['Health']['Status'] != 'healthy') or
            any(before[k] != after[k] for k in ('Config', 'Mounts', 'NetworkSettings'))):
        sys.exit(1)
except (ValueError, KeyError, TypeError, IndexError):
    sys.exit(1)
PY
                        then
                            echo 'Server migration verified (image, live health, mounts)'
                            exit 0
                        else
                            stage=verify_health_network_invalid
                        fi
                    elif [[ "$health_code" == 503 ]]; then
                        stage=verify_health_http_503
                        # Only a complete, exact upstream HealthStatus can refine 503.
                        if [[ -f "$tmp/health-body" ]] &&
                           [[ $(stat -c %s -- "$tmp/health-body" 2>/dev/null) -le 4096 ]]; then
                            stage=$(python3 - "$tmp/health-body" 2>/dev/null <<'PY' || printf '%s' verify_health_http_503
import json, re, sys
from datetime import datetime

# Go's time.Time JSON encoding: RFC3339 with optional 1-9 fractional digits.
# Parse calendar/time ranges without comparing against the current clock.
RFC3339 = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
    r'(?:\.[0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])\Z'
)

def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate key')
        obj[key] = value
    return obj

try:
    with open(sys.argv[1], 'rb') as f:
        body = f.read(4097)
    if not body or len(body) > 4096:
        raise ValueError('invalid length')
    value = json.loads(body, object_pairs_hook=unique)
    if (type(value) is not dict or set(value) !=
            {'status', 'timestamp', 'listeners', 'certificate_valid'} or
            value['status'] != 'unhealthy' or
            type(value['timestamp']) is not str or
            not RFC3339.fullmatch(value['timestamp']) or
            type(value['certificate_valid']) is not bool):
        raise ValueError('unexpected health schema')
    datetime.fromisoformat(value['timestamp'].replace('Z', '+00:00'))
    listeners = value['listeners']
    if listeners is None or listeners == []:
        print('verify_health_503_no_listener')
    elif (type(listeners) is list and all(type(item) is str and item
                                         for item in listeners)):
        print('verify_health_503_selfdial')
    else:
        raise ValueError('unexpected listeners')
except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
    print('verify_health_http_503')
PY
)
                        fi
                    else
                        stage=verify_health_http_status
                    fi
                else
                    curl_status=$?
                    if [[ $curl_status -eq 63 && "$health_code" == 503 ]]; then
                        stage=verify_health_http_503
                    fi
                fi
            fi
        else
            case $? in
                11) stage=verify_health_image_mismatch ;;
                12) stage=verify_health_mounts_changed ;;
                13) stage=verify_health_not_running ;;
                14) stage=verify_health_unhealthy ;;
                17) stage=verify_health_malformed_json ;;
                18) stage=verify_health_network_invalid ;;
            esac
        fi
    fi
    sleep 2
done
echo 'server migration verification failed' >&2
exit 1
