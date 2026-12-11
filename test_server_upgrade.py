"""Behavior tests for the scoped, state-preserving fixture server transition."""
import json
import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).parent / 'fixtures/upstream/upgrade-server.sh'


def run(tmp_path, *, owner=True, healthy=True, image=True, mounts=True,
        config_drift=False, config_missing_mount=False, docker_fail='', secret='',
        override_write_block=False, verify_fault='', recover=False,
        missing_health=False, endpoint='200', bridge_ip='172.19.0.3',
        health_address=':9000', network_driver='bridge', binding_fault='',
        post_curl_fault='', health_body=b''):
    work = tmp_path / 'nbfixture-test'
    work.mkdir()
    (work / 'owner-marker').write_text(str(work) if owner else 'different')
    (work / 'docker-compose.yml').write_text('services:\n  netbird-server:\n    image: netbirdio/netbird-server:0.82.0\n    volumes:\n      - netbird_data:/var/lib/netbird\n      - ./config.yaml:/etc/netbird/config.yaml\n')
    (work / 'compose.ci.yml').write_text('services:\n  netbird-server:\n    ports: ["80:80"]\n')
    (work / 'config.yaml').write_text(f'server:\n  healthcheckAddress: "{health_address}"\n')
    bindir = tmp_path / 'bin'
    bindir.mkdir()
    log = tmp_path / 'docker.log'
    stub = bindir / 'docker'
    stub.write_text('''#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ['DOCKER_LOG'], 'a') as log: log.write(' '.join(args) + '\\n')
work = Path(os.environ['WORK'])
if os.environ['DOCKER_FAIL'] and os.environ['DOCKER_FAIL'] in ' '.join(args):
    print(os.environ['SECRET'], file=sys.stderr)
    sys.exit(1)
if args[:2] == ['compose', '-f'] and 'config' in args:
    files = [args[i+1] for i, a in enumerate(args) if a == '-f']
    override = any(x.endswith('compose.upgrade.yml') for x in files)
    service = {'image': 'netbirdio/netbird-server:0.84.0' if override else 'netbirdio/netbird-server:0.82.0', 'volumes': [{'type':'volume','source':'netbird_data','target':'/var/lib/netbird'}, {'type':'bind','source':str(work/'config.yaml'),'target':'/etc/netbird/config.yaml'}], 'environment': {'NB_SETUP_PAT_ENABLED':'true'}, 'ports':['80:80']}
    if override and os.environ['CONFIG_DRIFT'] == '1': service['environment']['NB_SETUP_PAT_ENABLED'] = 'false'
    if os.environ['CONFIG_MISSING_MOUNT'] == '1': service['volumes'] = service['volumes'][1:]
    print(json.dumps({'services':{'netbird-server':service}}))
elif args[:2] == ['compose', '-f'] and 'ps' in args:
    if (work/'up-called').exists():
        if os.environ['VERIFY_FAULT'] == 'ps_error':
            print(os.environ['SECRET'], file=sys.stderr)
            sys.exit(1)
        attempts = work/'verify-attempts'
        if (work/'post-check-pending').exists():
            (work/'post-check-pending').unlink()
            n = int(attempts.read_text())
        else:
            n = int(attempts.read_text()) + 1 if attempts.exists() else 1
            attempts.write_text(str(n))
        if os.environ['VERIFY_FAULT'] == 'no_container' and (not os.environ['RECOVER'] or n == 1): sys.exit(0)
    if (work/'up-called').exists() and (work/'curl-called').exists() and os.environ['POST_CURL_FAULT'] == 'ps_swap':
        print('d'*64)
    else:
        print(('b' if (work/'up-called').exists() else 'c')*64)
elif args[:2] == ['compose', '-f'] and 'up' in args:
    (work / 'up-called').touch()
elif args[:2] == ['inspect', '-f']:
    if args[-1] in ('b'*64, 'c'*64, 'd'*64):
        n = int((work/'verify-attempts').read_text()) if (work/'verify-attempts').exists() else 0
        fault = os.environ['VERIFY_FAULT'] if (not os.environ['RECOVER'] or n == 1) else ''
        if fault == 'inspect':
            print(os.environ['SECRET'], file=sys.stderr)
            sys.exit(1)
        if fault == 'malformed_json':
            print('{"Config":', os.environ['SECRET'])
            sys.exit(0)
        if fault == 'unexpected':
            next(work.glob('.server-check.*/old-inspect.json')).unlink()
        if os.environ['OVERRIDE_WRITE_BLOCK'] == '1' and not (work/'up-called').exists():
            (work/'compose.upgrade.yml').mkdir()
            print(os.environ['SECRET'], file=sys.stderr)
        state = {'Running':fault != 'running' and not ((work/'curl-called').exists() and os.environ['POST_CURL_FAULT'] == 'stopped')}
        if not (os.environ['MISSING_HEALTH'] == '1' and (work/'up-called').exists()):
            state['Health'] = {'Status':'healthy' if os.environ['HEALTHY']=='1' and fault != 'health' else 'unhealthy'}
        container_id = ('b' if (work/'up-called').exists() else 'c')*64
        if os.environ['BINDING_FAULT'] == 'inspect_id' and (work/'up-called').exists(): container_id = 'd'*64
        endpoint_id = 'e'*64 if os.environ['BINDING_FAULT'] != 'attachment_endpoint' else 'f'*64
        print(json.dumps({'Id':container_id, 'Config':{'Image':'netbirdio/netbird-server:' + ('0.84.0' if os.environ['IMAGE_OK']=='1' and fault != 'image' and (work/'up-called').exists() else '0.82.0')}, 'Mounts':[{'Type':'volume','Name':'fixture_netbird_data','Destination':'/var/lib/netbird'}, {'Type':'bind','Source':str(work/'config.yaml'),'Destination':'/etc/netbird/config.yaml'}] if os.environ['MOUNTS_OK']=='1' and fault != 'mount' else [], 'State':state, 'NetworkSettings':{'Networks':{'fixture_default':{'NetworkID':'a'*64,'EndpointID':endpoint_id,'IPAddress':os.environ['BRIDGE_IP']}}}}))
    else: sys.exit(1)
elif args[:2] == ['network', 'inspect']:
    if args[-1] != 'a'*64: sys.exit(1)
    key = 'b'*64 if os.environ['BINDING_FAULT'] != 'network_other_container' else 'd'*64
    ip = os.environ['BRIDGE_IP'] if os.environ['BINDING_FAULT'] != 'network_other_ip' else '172.19.0.4'
    endpoint = 'e'*64 if os.environ['BINDING_FAULT'] != 'network_other_endpoint' else 'f'*64
    print(json.dumps({'Id':'a'*64, 'Driver':os.environ['NETWORK_DRIVER'], 'IPAM':{'Config':[{'Subnet':'172.19.0.0/16'}], 'Options':{}}, 'Containers':{key:{'Name':'nbfixture-test-netbird-server-1','EndpointID':endpoint,'MacAddress':'02:42:ac:13:00:03','IPv4Address':ip+'/16','IPv6Address':''}}}))
else: sys.exit(1)
''')
    stub.chmod(0o755)
    curl_log = tmp_path / 'curl.log'
    curl_stub = bindir / 'curl'
    curl_stub.write_text('''#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
with open(os.environ['CURL_LOG'], 'a') as log: log.write(' '.join(args) + '\\n')
calls = Path(os.environ['WORK']) / 'curl-attempts'
n = int(calls.read_text()) + 1 if calls.exists() else 1
calls.write_text(str(n))
(Path(os.environ['WORK']) / 'curl-called').touch()
if '--output' in args:
    payload = Path(os.environ['HEALTH_BODY_FILE']).read_bytes()
    cap = int(args[args.index('--max-filesize') + 1]) if '--max-filesize' in args else None
    Path(args[args.index('--output') + 1]).write_bytes(payload[:cap] if cap is not None else payload)
    if cap is not None and len(payload) > cap:
        print('503', end='')
        sys.exit(63)
if os.environ['ENDPOINT'] in ('recover', 'recover_503', 'recover_error_200') and n > 1:
    (Path(os.environ['WORK']) / 'post-check-pending').touch()
    print('200', end='')
elif os.environ['ENDPOINT'] == 'recover_503':
    print('503', end='')
elif os.environ['ENDPOINT'] == 'recover_error_200':
    print('200', end='')
    sys.exit(7)
elif os.environ['ENDPOINT'] == '503_then_404':
    print('503' if n == 1 else '404', end='')
elif os.environ['ENDPOINT'] == 'error':
    print(os.environ['SECRET'], file=sys.stderr)
    sys.exit(7)
elif os.environ['ENDPOINT'] == 'error_200':
    print('200', end='')
    sys.exit(7)
else:
    if os.environ['ENDPOINT'] == '200': (Path(os.environ['WORK']) / 'post-check-pending').touch()
    print(os.environ['ENDPOINT'], end='')
''')
    curl_stub.chmod(0o755)
    diagnostic = tmp_path / 'state' / 'server-transition-stage'
    body_file = tmp_path / 'health-fixture'
    body_file.write_bytes(health_body)
    diagnostic.parent.mkdir()
    env = dict(os.environ, PATH=f'{bindir}:{os.environ["PATH"]}', DOCKER_LOG=str(log), CURL_LOG=str(curl_log), WORK=str(work), HEALTHY=str(int(healthy)), IMAGE_OK=str(int(image)), MOUNTS_OK=str(int(mounts)), CONFIG_DRIFT=str(int(config_drift)), CONFIG_MISSING_MOUNT=str(int(config_missing_mount)), DOCKER_FAIL=docker_fail, SECRET=secret, OVERRIDE_WRITE_BLOCK=str(int(override_write_block)), VERIFY_FAULT=verify_fault, RECOVER=str(int(recover)), MISSING_HEALTH=str(int(missing_health)), ENDPOINT=endpoint, BRIDGE_IP=bridge_ip, NETWORK_DRIVER=network_driver, BINDING_FAULT=binding_fault, POST_CURL_FAULT=post_curl_fault, HEALTH_BODY_FILE=str(body_file), SERVER_HEALTH_ATTEMPTS='2' if recover else '1')
    result = subprocess.run(['bash', str(SCRIPT), str(work), '0.82.0', '0.84.0', str(diagnostic)], env=env, capture_output=True, text=True, timeout=15)
    return result, log.read_text() if log.exists() else '', work


def test_scoped_upgrade_preserves_compose_and_uses_server_only_recreate(tmp_path):
    result, log, work = run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert (work / 'compose.upgrade.yml').read_text() == 'services:\n  netbird-server:\n    image: netbirdio/netbird-server:0.84.0\n'
    assert 'up -d --no-deps --force-recreate netbird-server' in log
    assert 'down' not in log and 'netbird-peer' not in log
    assert (work / 'config.yaml').read_text() == 'server:\n  healthcheckAddress: ":9000"\n'


def test_missing_docker_health_with_live_endpoint_succeeds(tmp_path):
    result, _, work = run(tmp_path, missing_health=True)
    assert result.returncode == 0, result.stderr
    invocation = (tmp_path / 'curl.log').read_text()
    assert 'http://172.19.0.3:9000/health' in invocation
    assert '--max-time 3' in invocation and '--connect-timeout 2' in invocation
    assert '--noproxy *' in invocation
    assert invocation.startswith('-q ')
    assert (work / 'curl-called').exists()
    assert not (tmp_path / 'state' / 'server-transition-stage').exists()


def test_same_subnet_wrong_container_cannot_release_on_http_200(tmp_path):
    for fault in ('inspect_id', 'network_other_container', 'attachment_endpoint',
                  'network_other_endpoint', 'network_other_ip'):
        location = tmp_path / fault
        location.mkdir()
        result, _, work = run(location, missing_health=True, binding_fault=fault,
                              secret='SYNTHETIC_DOCKER_SECRET')
        assert result.returncode != 0, fault
        assert not (work / 'curl-called').exists(), fault
        assert (location / 'state' / 'server-transition-stage').read_text() == 'verify_health_network_invalid\n', fault
        assert 'SYNTHETIC_DOCKER_SECRET' not in result.stderr + result.stdout, fault


def test_wrong_endpoint_failure_stage_does_not_resume_guest(tmp_path):
    from test_server_phase import phase

    upgrade = tmp_path / 'upgrade'
    upgrade.mkdir()
    result, _, _ = run(upgrade, missing_health=True,
                       binding_fault='network_other_container')
    assert result.returncode != 0
    stage = (upgrade / 'state' / 'server-transition-stage').read_text().strip()
    host = tmp_path / 'host'
    host.mkdir()
    host_result, _, state, partial = phase(host, upgrade_ok=False, stage_code=stage)
    assert host_result.returncode != 0
    assert host_result.stderr.strip() == 'server migration failed: server_transition_failed (stage: verify_health_network_invalid)'
    assert not (state / 'config' / 'continue-server-upgrade').exists()
    assert partial == {'version_upgrade': True, 'server_migration': False,
                       'server_migration_reason': 'server_transition_failed'}


def test_post_curl_container_swap_or_stop_cannot_release(tmp_path):
    for fault in ('ps_swap', 'stopped'):
        location = tmp_path / fault
        location.mkdir()
        result, _, work = run(location, missing_health=True, post_curl_fault=fault)
        assert result.returncode != 0, fault
        assert (work / 'curl-called').exists(), fault
        assert (location / 'state' / 'server-transition-stage').read_text() == 'verify_health_network_invalid\n', fault


def test_missing_health_rejects_unhealthy_or_unreachable_endpoint(tmp_path):
    for endpoint, expected in (('503', 'verify_health_http_503'),
                               ('404', 'verify_health_http_status'),
                               ('error', 'verify_health_http_curl_failed'),
                               ('error_200', 'verify_health_http_curl_failed')):
        location = tmp_path / endpoint
        location.mkdir()
        result, _, _ = run(location, missing_health=True, endpoint=endpoint,
                           secret='SYNTHETIC_CURL_SECRET')
        assert result.returncode != 0
        assert (location / 'state' / 'server-transition-stage').read_text() == expected + '\n'
        assert 'SYNTHETIC_CURL_SECRET' not in result.stderr + result.stdout
        assert 'SYNTHETIC_CURL_SECRET' not in (location / 'state' / 'server-transition-stage').read_text()
        assert len(expected.encode()) <= 32


def test_unhealthy_docker_health_rejects_even_when_endpoint_returns_200(tmp_path):
    result, _, _ = run(tmp_path, healthy=False)
    assert result.returncode != 0
    assert (tmp_path / 'state' / 'server-transition-stage').read_text() == 'verify_health_unhealthy\n'
    assert not (tmp_path / 'curl.log').exists()


def test_healthy_docker_health_does_not_replace_live_http_check(tmp_path):
    result, _, _ = run(tmp_path, endpoint='503')
    assert result.returncode != 0
    assert (tmp_path / 'state' / 'server-transition-stage').read_text() == 'verify_health_http_503\n'


def test_invalid_bridge_ip_or_configured_port_rejected_without_curl(tmp_path):
    for name, options in (('ip', {'bridge_ip': '127.0.0.1'}),
                          ('port', {'health_address': ':not-a-port'}),
                          ('non_bridge', {'network_driver': 'macvlan'}),
                          ('outside_subnet', {'bridge_ip': '172.20.0.3'})):
        location = tmp_path / name
        location.mkdir()
        result, _, _ = run(location, missing_health=True, **options)
        assert result.returncode != 0
        assert not (location / 'curl.log').exists()
        if name in ('non_bridge', 'outside_subnet'):
            assert (location / 'state' / 'server-transition-stage').read_text() == 'verify_health_network_invalid\n'


def test_endpoint_recovers_on_retry(tmp_path):
    for endpoint in ('recover_503', 'recover_error_200'):
        location = tmp_path / endpoint
        location.mkdir()
        result, _, work = run(location, missing_health=True, endpoint=endpoint, recover=True)
        assert result.returncode == 0, result.stderr
        assert (work / 'curl-attempts').read_text() == '2'
        assert not (location / 'state' / 'server-transition-stage').exists()


def test_exhausted_http_retries_report_only_final_attempt(tmp_path):
    result, _, work = run(tmp_path, missing_health=True, endpoint='503_then_404',
                          recover=True)
    assert result.returncode != 0
    assert (work / 'curl-attempts').read_text() == '2'
    assert (tmp_path / 'state' / 'server-transition-stage').read_text() == 'verify_health_http_status\n'


def test_real_upgrade_http_subreasons_cross_host_allowlist_without_secret(tmp_path):
    from test_server_phase import phase

    for endpoint, expected in (('error_200', 'verify_health_http_curl_failed'),
                               ('503', 'verify_health_http_503'),
                               ('418', 'verify_health_http_status')):
        location = tmp_path / endpoint
        location.mkdir()
        result, _, _ = run(location, missing_health=True, endpoint=endpoint,
                           secret='SYNTHETIC_CURL_SECRET')
        assert result.returncode != 0
        stage = (location / 'state' / 'server-transition-stage').read_text().strip()
        assert stage == expected
        host = tmp_path / ('host_' + endpoint)
        host.mkdir()
        host_result, _, state, partial = phase(host, upgrade_ok=False, stage_code=stage)
        assert host_result.returncode != 0
        assert host_result.stderr.strip() == f'server migration failed: server_transition_failed (stage: {expected})'
        assert not (state / 'config' / 'continue-server-upgrade').exists()
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'server_transition_failed'}
        assert 'SYNTHETIC_CURL_SECRET' not in host_result.stdout + host_result.stderr


def test_503_body_classification_is_fixed_private_and_fail_closed(tmp_path):
    from test_server_phase import phase

    def body(listeners, **extra):
        return json.dumps(dict(status='unhealthy', timestamp='2026-12-11T12:00:00Z',
                               listeners=listeners, certificate_valid=False,
                               **extra)).encode()

    cases = (
        ('nil_listeners', body(None), 'verify_health_503_no_listener'),
        ('empty_listeners', body([]), 'verify_health_503_no_listener'),
        ('selfdial', body(['rels']), 'verify_health_503_selfdial'),
        ('selfdial_certificate_false', body(['rel']), 'verify_health_503_selfdial'),
        ('malformed', b'{"status":"unhealthy","secret":"SYNTHETIC_BODY_SECRET"', 'verify_health_http_503'),
        ('unexpected', body(['rels'], secret='SYNTHETIC_BODY_SECRET'), 'verify_health_http_503'),
        ('wrong_status', body(['rels']).replace(b'unhealthy', b'healthy'), 'verify_health_http_503'),
        ('wrong_listeners', body([42]), 'verify_health_http_503'),
        ('duplicate', body(['rels'])[:-1] + b',"listeners":[]}', 'verify_health_http_503'),
        ('oversize_chunked', body(['rels']) + b' ' * 5000 + b'SYNTHETIC_BODY_SECRET', 'verify_health_http_503'),
        ('exact_limit', body(['rels']) + b' ' * (4096 - len(body(['rels']))), 'verify_health_503_selfdial'),
    )
    for name, response, expected in cases:
        location = tmp_path / name
        location.mkdir()
        result, _, work = run(location, missing_health=True, endpoint='503', health_body=response,
                              secret='SYNTHETIC_CURL_SECRET')
        assert result.returncode != 0, name
        stage = (location / 'state' / 'server-transition-stage').read_text().strip()
        assert stage == expected, name
        assert len(stage.encode()) <= 32
        assert '--max-filesize 4096' in (location / 'curl.log').read_text(), name
        assert not list(work.glob('.server-check.*')), name
        host = tmp_path / ('host_' + name)
        host.mkdir()
        host_result, _, state, partial = phase(host, upgrade_ok=False, stage_code=stage)
        assert host_result.returncode != 0
        assert host_result.stderr.strip() == f'server migration failed: server_transition_failed (stage: {expected})'
        assert not (state / 'config' / 'continue-server-upgrade').exists()
        assert partial == {'version_upgrade': True, 'server_migration': False,
                           'server_migration_reason': 'server_transition_failed'}
        for output in (result.stdout, result.stderr, host_result.stdout, host_result.stderr,
                       (location / 'state' / 'server-transition-stage').read_text()):
            assert 'SYNTHETIC_BODY_SECRET' not in output and 'SYNTHETIC_CURL_SECRET' not in output
            assert 'http://' not in output


def test_503_timestamp_must_be_valid_rfc3339_not_just_nonempty(tmp_path):
    timestamps = (
        ('invalid_text', 'not-a-time', 'verify_health_http_503'),
        ('invalid_month', '2026-13-11T12:00:00Z', 'verify_health_http_503'),
        ('invalid_offset', '2026-12-11T12:00:00+25:00', 'verify_health_http_503'),
        ('invalid_missing_timezone', '2026-12-11T12:00:00', 'verify_health_http_503'),
        ('invalid_fraction', '2026-12-11T12:00:00.1234567890Z', 'verify_health_http_503'),
        ('valid_z', '2026-12-11T12:00:00Z', 'verify_health_503_selfdial'),
        ('valid_nano_zone', '2026-12-11T12:00:00.123456789+02:30', 'verify_health_503_selfdial'),
        ('valid_negative_zone', '2026-12-11T12:00:00.1-05:00', 'verify_health_503_selfdial'),
    )
    for name, timestamp, expected in timestamps:
        location = tmp_path / name
        location.mkdir()
        body = json.dumps({'status': 'unhealthy', 'timestamp': timestamp,
                           'listeners': ['rels'], 'certificate_valid': False}).encode()
        result, _, work = run(location, missing_health=True, endpoint='503', health_body=body)
        assert result.returncode != 0, name
        assert (location / 'state' / 'server-transition-stage').read_text() == expected + '\n', name
        assert not list(work.glob('.server-check.*')), name


def test_503_deep_json_falls_back_without_traceback(tmp_path):
    body = b'[' * 1100 + b'0' + b']' * 1100
    result, _, work = run(tmp_path, missing_health=True, endpoint='503', health_body=body)
    assert result.returncode != 0
    assert (tmp_path / 'state' / 'server-transition-stage').read_text() == 'verify_health_http_503\n'
    assert 'Traceback' not in result.stderr + result.stdout
    assert not list(work.glob('.server-check.*'))


def test_503_body_retry_success_has_no_stage_or_private_body(tmp_path):
    response = b'{"status":"unhealthy","timestamp":"2026-12-11T12:00:00Z","listeners":["rels"],"certificate_valid":false}'
    result, _, work = run(tmp_path, missing_health=True, endpoint='recover_503',
                          recover=True, health_body=response)
    assert result.returncode == 0, result.stderr
    assert (work / 'curl-attempts').read_text() == '2'
    assert not (tmp_path / 'state' / 'server-transition-stage').exists()
    assert not list(work.glob('.server-check.*'))


def test_refuses_unowned_fixture_before_docker(tmp_path):
    result, log, _ = run(tmp_path, owner=False)
    assert result.returncode != 0 and not log


def test_unhealthy_or_wrong_live_image_or_mounts_fail(tmp_path):
    for key in ('healthy', 'image', 'mounts'):
        location = tmp_path / key
        location.mkdir()
        result, _, _ = run(location, **{key: False})
        assert result.returncode != 0, key


def test_changed_merged_service_settings_or_missing_original_mount_rejected_before_up(tmp_path):
    for key in ('config_drift', 'config_missing_mount'):
        location = tmp_path / key
        location.mkdir()
        result, log, work = run(location, **{key: True})
        assert result.returncode != 0, key
        assert 'up -d' not in log, key
        assert not (work / 'up-called').exists(), key


def test_rejects_non_numeric_image_tag(tmp_path):
    result, _, work = run(tmp_path)
    result = subprocess.run(['bash', str(SCRIPT), str(work), '0.82.0', 'latest'], capture_output=True, text=True)
    assert result.returncode != 0


def test_failure_stages_are_fixed_and_independent(tmp_path):
    cases = (
        ('preflight', {'owner': False}, 'preflight'),
        ('compose_before', {'docker_fail': 'config --format json'}, 'compose_before'),
        ('inspect_before', {'docker_fail': 'inspect -f'}, 'inspect_before'),
        ('compose_after', {'docker_fail': 'compose.upgrade.yml config'}, 'compose_after'),
        ('config_invariant', {'config_drift': True}, 'config_invariant'),
        ('recreate', {'docker_fail': 'up -d'}, 'recreate'),
        ('verify_health', {'healthy': False}, 'verify_health_unhealthy'),
    )
    for name, options, expected in cases:
        location = tmp_path / name
        location.mkdir()
        result, _, _ = run(location, **options)
        assert result.returncode != 0, name
        assert (location / 'state' / 'server-transition-stage').read_text() == expected + '\n', name


def test_success_does_not_leave_diagnostic_and_docker_secret_is_not_diagnostic(tmp_path):
    good = tmp_path / 'good'
    good.mkdir()
    result, _, _ = run(good)
    assert result.returncode == 0
    assert not (good / 'state' / 'server-transition-stage').exists()
    bad = tmp_path / 'bad'
    bad.mkdir()
    result, _, _ = run(bad, docker_fail='up -d', secret='SYNTHETIC_DOCKER_SECRET')
    assert result.returncode != 0
    assert (bad / 'state' / 'server-transition-stage').read_text() == 'recreate\n'
    assert 'SYNTHETIC_DOCKER_SECRET' not in result.stderr + result.stdout


def test_override_write_failure_after_inspect_is_not_reported_as_inspect_failure(tmp_path):
    result, log, work = run(tmp_path, override_write_block=True,
                            secret='SYNTHETIC_DOCKER_SECRET')
    assert result.returncode != 0
    assert 'inspect -f' in log
    assert 'compose.upgrade.yml config' not in log
    assert 'up -d' not in log and not (work / 'up-called').exists()
    assert (work / 'compose.upgrade.yml').is_dir()
    assert (tmp_path / 'state' / 'server-transition-stage').read_text() == 'override_write\n'
    assert 'SYNTHETIC_DOCKER_SECRET' not in (tmp_path / 'state' / 'server-transition-stage').read_text()


def test_last_health_attempt_reports_only_fixed_subreason(tmp_path):
    for fault, expected in (
        ('no_container', 'verify_health_no_container'),
        ('inspect', 'verify_health_inspect_failed'),
        ('image', 'verify_health_image_mismatch'),
        ('mount', 'verify_health_mounts_changed'),
        ('running', 'verify_health_not_running'),
        ('health', 'verify_health_unhealthy'),
        ('malformed_json', 'verify_health_malformed_json'),
    ):
        location = tmp_path / fault
        location.mkdir()
        result, _, work = run(location, verify_fault=fault, secret='SYNTHETIC_DOCKER_SECRET')
        assert result.returncode != 0, fault
        assert (location / 'state' / 'server-transition-stage').read_text() == expected + '\n', fault


def test_unexpected_health_errors_keep_generic_checkpoint(tmp_path):
    for fault in ('unexpected', 'ps_error'):
        location = tmp_path / fault
        location.mkdir()
        result, _, _ = run(location, verify_fault=fault, secret='SYNTHETIC_DOCKER_SECRET')
        assert result.returncode != 0, fault
        assert (location / 'state' / 'server-transition-stage').read_text() == 'verify_health\n', fault


def test_health_retry_recovers_and_leaves_no_diagnostic(tmp_path):
    for fault in ('no_container', 'inspect', 'image', 'mount', 'running', 'health', 'malformed_json'):
        location = tmp_path / fault
        location.mkdir()
        result, _, work = run(location, verify_fault=fault, recover=True,
                              secret='SYNTHETIC_DOCKER_SECRET')
        assert result.returncode == 0, (fault, result.stderr)
        assert (work / 'verify-attempts').read_text() == '2', fault
        assert not (location / 'state' / 'server-transition-stage').exists(), fault
