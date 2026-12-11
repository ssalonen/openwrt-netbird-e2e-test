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
        if python3 - "$tmp/old-inspect.json" "$tmp/new-inspect.json" "$new" "$work/config.yaml" > "$tmp/health-target" 2>/dev/null <<'PY'
import ipaddress, json, re, sys
try:
    old, new = (json.load(open(p)) for p in sys.argv[1:3])
    version, config = sys.argv[3:]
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
    if not re.fullmatch(r'[0-9a-f]{64}', network_id):
        sys.exit(17)
    ip = ipaddress.IPv4Address(attachment['IPAddress'])
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        sys.exit(17)
    print(ip, addresses[0], network_id)
except (ValueError, KeyError, TypeError, AttributeError, IndexError):
    sys.exit(17)
PY
        then
            read -r health_ip health_port network_id < "$tmp/health-target"
            if ! docker network inspect -f '{{json .}}' "$network_id" > "$tmp/network.json" 2>/dev/null; then
                stage=verify_health_inspect_failed
            elif ! python3 - "$tmp/network.json" "$network_id" "$health_ip" 2>/dev/null <<'PY'
import ipaddress, json, sys
try:
    network = json.load(open(sys.argv[1]))
    ip = ipaddress.IPv4Address(sys.argv[3])
    if (network['Id'] != sys.argv[2] or network['Driver'] != 'bridge' or
            not any(ip in ipaddress.IPv4Network(entry['Subnet'])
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
                if health_code=$(curl --silent --noproxy '*' --connect-timeout 2 --max-time 3 \
                    --output /dev/null --write-out '%{http_code}' \
                    "http://${health_ip}:${health_port}/health" 2>/dev/null); then
                    if [[ "$health_code" == 200 ]]; then
                        echo 'Server migration verified (image, live health, mounts)'
                        exit 0
                    fi
                fi
                stage=verify_health_http_unhealthy
            fi
        else
            case $? in
                11) stage=verify_health_image_mismatch ;;
                12) stage=verify_health_mounts_changed ;;
                13) stage=verify_health_not_running ;;
                14) stage=verify_health_unhealthy ;;
                17) stage=verify_health_malformed_json ;;
            esac
        fi
    fi
    sleep 2
done
echo 'server migration verification failed' >&2
exit 1
