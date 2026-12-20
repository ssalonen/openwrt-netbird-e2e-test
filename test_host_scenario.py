"""Behavioral host scenario tests; external resource seams are simulated."""
import json
from contextlib import redirect_stderr
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, cast
from unittest.mock import patch

import unittest

from host_runtime import HostGateError, RunConfig, RunMode
from host_serial import SerialEvidence, await_baseline, await_client_prefix, await_final
from host_scenario import run_version_upgrade, migrate_server
from serial_test_fixtures import BASE, NEW, PREFIX, FINAL


def test_late_baseline_ip_cannot_release_guest_or_server():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        early = b'E2E-BASELINE-IP: 100.4.5.6\n'
        for data in (PREFIX.replace(early, b'') + early,
                     PREFIX.replace(early, b'').replace(b'UPGRADE-BASELINE-READY\n',
                                                       b'UPGRADE-BASELINE-READY\n' + early),
                     PREFIX.replace(early, b'').replace(b'UPGRADE-CLIENT-PHASE-READY\n',
                                                       b'UPGRADE-CLIENT-PHASE-READY\n' + early),
                     PREFIX.replace(early, b''), PREFIX + early):
            log.write_bytes(data)
            with unittest.TestCase().assertRaises(HostGateError):
                await_client_prefix(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError):
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: None, pause=lambda _: None)
                command.assert_not_called()
            assert not (c.state / 'config/continue-server-upgrade').exists()
        log.write_bytes(PREFIX.replace(early, b'').replace(b'UPGRADE-BASELINE-READY\n',
                                                   b'UPGRADE-BASELINE-READY\n' + early).split(
                                                       b'UPGRADE-IN-PLACE-PASS\n')[0])
        with unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, attempts=1, pause=lambda _: None)


def test_unknown_first_terminal_never_releases_server_migration():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        log.write_bytes(b'prefix FAIL: retired-secret\n' + PREFIX)
        with unittest.TestCase().assertRaises(HostGateError):
            await_client_prefix(SerialEvidence(log), BASE, NEW, collector=lambda: 0,
                                attempts=1, pause=lambda _: None)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        with patch('host_scenario.run_checked') as command:
            with unittest.TestCase().assertRaises(HostGateError):
                migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                               collector=lambda: 0, pause=lambda _: None)
            command.assert_not_called()
        assert not (c.state / 'config/continue-server-upgrade').exists()


def test_any_unterminated_tail_blocks_phase_gates_and_mutation():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        for tail in (b'FAIL: unknown', b'FAIL: status-transport-invalid', b'\x00', b'private material'):
            log.write_bytes(PREFIX + tail)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError):
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: None, pause=lambda _: None)
                command.assert_not_called()
            assert not (c.state / 'config/continue-server-upgrade').exists()
        log.write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0] + b'FAIL: unknown')
        with unittest.TestCase().assertRaises(HostGateError):
            await_baseline(SerialEvidence(log), BASE, attempts=1, pause=lambda _: None)
        log.write_bytes(PREFIX + FINAL + b'\x00')
        with unittest.TestCase().assertRaises(HostGateError):
            await_final(SerialEvidence(log), BASE, NEW, attempts=1, pause=lambda _: None)


def test_ready_with_unknown_failure_or_exited_collector_cannot_migrate():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        for extra, exit_code, reason in ((b'FAIL: unknown SYNTHETIC_SECRET\n', 1, 'client_collector_exit'),
                                         (b'FAIL: status-transport-invalid\n', 1, 'client_guest_failure'),
                                         (b'', 1, 'client_collector_exit')):
            log.write_bytes(PREFIX + extra)
            with patch('host_scenario.run_checked') as command:
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    migrate_server(c, fixture, SerialEvidence(log), '100.4.5.6',
                                   collector=lambda: exit_code, pause=lambda _: None)
                assert error.exception.reason == reason
                assert 'SYNTHETIC_SECRET' not in repr(error.exception)
                command.assert_not_called()
        log.write_bytes(PREFIX + b'FAIL: unknown\n')
        with unittest.TestCase().assertRaises(HostGateError):
            await_client_prefix(SerialEvidence(log), BASE, NEW, collector=lambda: None,
                                attempts=1, pause=lambda _: None)
        log.write_bytes(PREFIX + FINAL)
        assert await_final(SerialEvidence(log), BASE, NEW, collector=lambda: 0,
                           attempts=1, pause=lambda _: None) == NEW


def test_guest_diagnostic_survives_cleanup_without_changing_partial_result():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        log = c.state / 'console.log'
        log.write_bytes(b'FAIL: package-invalid\nFAIL: status-transport-invalid\n'
                        b'FAIL: unknown SYNTHETIC_SECRET\n')
        output = StringIO()
        def scenario(_):
            await_baseline(SerialEvidence(log), BASE, collector=lambda: 1, attempts=1)
        def cleanup(_):
            log.unlink()
        with patch('host_scenario._verify_cleanup', side_effect=cleanup), redirect_stderr(output), \
             unittest.TestCase().assertRaises(HostGateError) as error:
            _execute(c, scenario)
        assert error.exception.reason == 'baseline_guest_failure'
        assert error.exception.__context__ is None
        assert not log.exists()
        assert output.getvalue() == 'FAIL: package-invalid\n'
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'baseline_guest_failure'}


def config(tmp, mode=RunMode.VERSION):
    root = Path(tmp)
    return RunConfig('x86_64', root / 'image', mode, NEW, BASE, root / 'fixture', root / 'state',
                     'peer', 'e2elocal', root / 'apk' if mode != RunMode.FRESH else None,
                     'a'*40, '1', '1', 'b'*64)


def test_migration_requires_prefix_and_reference_and_resumes_only_after_helper():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        log.write_bytes(PREFIX.replace(b'UPGRADE-P2P-PASS\n', b''))
        class Fixture:
            peer_ip = BASE
            server_ip = '192.0.2.1'
            peer_token = 'token'
        with patch('host_scenario.run_checked') as command:
            with unittest.TestCase().assertRaises(HostGateError):
                migrate_server(c, Fixture(), SerialEvidence(log), '100.4.5.6', collector=lambda: 1)
            command.assert_not_called()


def test_peer_status_uses_same_owned_docker_daemon_as_fixture():
    from host_scenario import _peer_status
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'peer_token': 'owned'})()
        peer_id = 'a' * 64
        status = ('Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\n'
                  'Daemon version: 0.82.0\n')
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        with patch.dict('os.environ', hostile), \
             patch('host_runtime.run_checked', side_effect=[c.peer + '\n', peer_id + '\n', 'owned\n']) as owned, \
             patch('host_scenario.run_checked', return_value=status) as command:
            assert _peer_status(c, fixture, 'reference_before_invalid') == BASE
        calls = owned.call_args_list + command.call_args_list
        assert len(calls) == 4
        assert [call.args[0][:2] for call in calls] == [
            ['docker', 'ps'], ['docker', 'inspect'], ['docker', 'inspect'], ['docker', 'exec']]
        for call in calls:
            assert call.kwargs.get('env') == {
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME': str(c.fixture_work.parent), 'LANG': 'C'}


def test_server_image_measurement_binds_compose_id_owner_and_version():
    from host_scenario import _server_image
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c = RunConfig(c.arch, c.image, c.mode, c.candidate_version, c.fixture_version,
                      Path(tmp) / 'nbfixture-123456-x86-64', c.state, c.peer, c.run_id)
        old_id = 'a' * 64
        def image(version=BASE, identity=old_id, service='netbird-server', project=None):
            return json.dumps({'Id': identity, 'Config': {
                'Image': 'netbirdio/netbird-server:' + version,
                'Labels': {'com.docker.compose.project': project or c.fixture_work.name,
                           'com.docker.compose.service': service}}, 'State': {'Running': True}})
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        for inspected, expected_error in ((image(), None), (image(version=NEW), 'server_image_invalid'),
                                          (image(identity='b'*64), 'server_image_invalid'),
                                          (image(service='other'), 'server_image_invalid'),
                                          (image(project='foreign'), 'server_image_invalid')):
            with patch.dict('os.environ', hostile), \
                 patch('host_scenario.run_checked', side_effect=[old_id + '\n', inspected]) as command:
                if expected_error is None:
                    assert _server_image(c, BASE, upgraded=False) == (BASE, old_id)
                else:
                    with unittest.TestCase().assertRaises(HostGateError) as error:
                        _server_image(c, BASE, upgraded=False)
                    assert error.exception.reason == expected_error
                assert command.call_args_list[1].args[0][-1] == old_id
                for call in command.call_args_list:
                    assert call.kwargs.get('env') == {
                        'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                        'HOME': str(c.fixture_work.parent), 'LANG': 'C'}
        with patch('host_scenario.run_checked', side_effect=[old_id + '\n', image()]):
            with unittest.TestCase().assertRaises(HostGateError):
                _server_image(c, NEW, upgraded=True)


def test_server_image_mismatch_or_reused_container_blocks_resume():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        for observations, reason, helper_calls in (
            ([(NEW, 'a'*64)], 'server_image_invalid', 0),
            ([(BASE, 'a'*64), (BASE, 'b'*64)], 'server_image_invalid', 1),
            ([(BASE, 'a'*64), (NEW, 'a'*64)], 'server_image_invalid', 1)):
            def cli(argv, **kwargs):
                if argv[0].endswith('upgrade-server.sh'):
                    return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
                return status
            with patch('host_scenario._server_image', side_effect=(
                    [HostGateError(reason)] if helper_calls == 0 else
                    [observations[0], HostGateError(reason) if observations[1][0] == BASE else observations[1]])), \
                 patch('host_scenario._container_owned', return_value='b'*64), \
                 patch('host_scenario.run_checked', side_effect=cli) as command:
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
                assert error.exception.reason == reason
                assert sum(call.args[0][0].endswith('upgrade-server.sh') for call in command.call_args_list) == helper_calls
                assert not (c.state / 'config/continue-server-upgrade').exists()


def test_server_helper_verified_id_must_match_measured_new_container():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        def cli(argv, **kwargs):
            if argv[0].endswith('upgrade-server.sh'):
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'c'*64 + '\n'
            return status
        with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
            assert error.exception.reason == 'server_image_invalid'
        assert not (c.state / 'config/continue-server-upgrade').exists()


def test_server_migration_runs_after_real_prefix_and_stages_are_fixed():
    from host_scenario import _stage
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        log = c.state / 'console.log'
        log.write_bytes(PREFIX)
        class Fixture:
            peer_ip = '100.4.5.7'
            server_ip = '192.0.2.1'
            peer_token = 'token'
        status = ('Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\n'
                  'Daemon version: 0.82.0\n')
        hostile = {'VERSION_UPGRADE_APK': '/nonexistent/ambient.apk',
                   'UPGRADE_APK': '/nonexistent/other.apk',
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        def cli(argv, **kwargs):
            if argv[0] in ('docker', 'python3'):
                assert kwargs.get('env') == {
                    'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                    'HOME': str(c.fixture_work.parent), 'LANG': 'C'}
            if argv[0].endswith('upgrade-server.sh'):
                assert kwargs['env']['PATH'] == '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
                assert kwargs['env']['LANG'] == 'C'
                assert not set(kwargs['env']) & set(hostile)
                assert not (c.state / 'config/continue-server-upgrade').exists()
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
            return status
        with patch.dict('os.environ', hostile), \
             patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]) as images, \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            measured = migrate_server(c, Fixture(), SerialEvidence(log), '100.4.5.6')
            assert (measured.reference_before, measured.reference_after,
                    measured.server_before, measured.server_after) == (BASE, BASE, BASE, NEW)
            assert images.call_count == 2
        assert (c.state / 'config/continue-server-upgrade').exists()
        stage = c.state / 'stage'
        for data in (b'verify_health_api_invalid\x00\n', b'verify_health_api_invalid\nSECRET',
                     b'unknown\n', b'verify_health_api_invalid\r\n'):
            stage.write_bytes(data)
            assert _stage(stage) is None
        stage.write_bytes(b'verify_health_api_invalid\n')
        assert _stage(stage) == 'verify_health_api_invalid'


def test_complete_upgrade_uses_one_owned_fixture_and_exact_success_schema():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        (c.fixture_work / 'state').mkdir(parents=True)
        (c.fixture_work / 'state/setup-key').write_text('synthetic-secret')
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'config/setup-key').write_text('synthetic-secret')
        (c.state / 'console.log').write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0])
        class Fixture:
            enters = 0
            peer_ip = '100.4.5.7'
            server_ip = '192.0.2.1'
            peer_token = 'token'
            def __init__(self, _): pass
            def __enter__(self):
                type(self).enters += 1
                return self
            def __exit__(self, *_): pass
        class VM:
            def __init__(self, *_args, **_kwargs): pass
            def __enter__(self):
                self.serial_collector = self
                return self
            def __exit__(self, *_): pass
            def start_serial_collector(self): pass
            def poll(self): return None
        def migrate(config, fixture, evidence, ip, **kwargs):
            assert Fixture.enters == 1
            assert (c.state / 'config/continue-upgrade').exists()
            assert await_client_prefix(evidence, BASE, NEW) == ip
            (c.state / 'console.log').write_bytes(PREFIX + FINAL)
            (c.state / 'config/continue-server-upgrade').touch()
            from host_scenario import MigrationEvidence
            return MigrationEvidence(BASE, BASE, BASE, NEW, 'b'*64)
        def identity(_config, _fixture, _ip, _filename, mode, _reason):
            if mode == 'baseline':
                (c.state / 'console.log').write_bytes(PREFIX)
        with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
             patch('host_scenario._peer_status', return_value=BASE), \
             patch('host_scenario._identity', side_effect=identity), patch('host_scenario.migrate_server', side_effect=migrate), \
             patch('host_scenario._server_image', return_value=(NEW, 'b'*64)), \
             patch('host_scenario._verify_cleanup'):
            run_version_upgrade(c)
        result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
        assert len(result) == 33
        assert result['baseline_version'] == BASE
        assert result['candidate_guest_version'] == NEW
        assert result['reference_version'] == BASE
        assert result['server_after_version'] == NEW
        assert all(value is True for value in result.values() if isinstance(value, bool))
        assert 'synthetic-secret' not in repr(result)
        Fixture.enters = 0
        (c.state / 'config/setup-key').write_text('synthetic-secret')
        (c.state / 'config/continue-upgrade').unlink()
        (c.state / 'console.log').write_bytes(PREFIX.split(b'UPGRADE-IN-PLACE-PASS\n')[0])
        with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
             patch('host_scenario._peer_status', return_value=BASE), \
             patch('host_scenario._identity', side_effect=identity), \
             patch('host_scenario.migrate_server', side_effect=migrate), \
             patch('host_scenario._server_image', return_value=(NEW, 'c'*64)), \
             patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError):
                run_version_upgrade(c)
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'reference_final_changed'}


def test_fresh_and_conffile_use_distinct_serial_proofs_and_cleanup():
    from host_scenario import run_fresh, run_conffile_upgrade
    for mode, route in ((RunMode.FRESH, run_fresh), (RunMode.CONFFILE, run_conffile_upgrade)):
        with TemporaryDirectory() as tmp:
            c = config(tmp, mode)
            (c.fixture_work / 'state').mkdir(parents=True)
            (c.fixture_work / 'state/setup-key').write_text('synthetic-secret')
            c.state.mkdir()
            (c.state / 'console.log').write_bytes(
                (b'CONFFILE-UPGRADE-PASS\n' if mode == RunMode.CONFFILE else b'') +
                b'P2P-OVERLAY-PASS\nE2E-GUEST-VERSION: 0.84.0\nRELAY-OVERLAY-PASS\n')
            class Fixture:
                peer_ip = '100.4.5.7'
                server_ip = '192.0.2.1'
                peer_token = 'token'
                def __init__(self, _): pass
                def __enter__(self): return self
                def __exit__(self, *_): pass
            class VM:
                def __init__(self, *_args, **_kwargs): pass
                def __enter__(self):
                    self.serial_collector = self
                    return self
                def __exit__(self, *_): pass
                def start_serial_collector(self): pass
                def poll(self): return None
            with patch('host_scenario.Fixture', Fixture), patch('host_scenario.GuestVM', VM), \
                 patch('host_scenario._peer_status', return_value=NEW), \
                 patch('host_scenario._verify_cleanup') as verify:
                route(c)
                verify.assert_called_once_with(c)
            assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
                'p2p_connection': True, 'p2p_payload': True, 'relay_connection': True,
                'relay_payload': True, 'guest_version': NEW, 'reference_version': NEW}


def test_failed_resume_signal_yields_fixed_reason_after_migration():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.state.mkdir()
        (c.state / 'config').mkdir()
        (c.state / 'config/continue-server-upgrade').touch()
        (c.state / 'console.log').write_bytes(PREFIX)
        fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                        'peer_token': 'owned'})()
        status = 'Management: Connected\nSignal: Connected\nNetBird IP: 100.4.5.7\nDaemon version: 0.82.0\n'
        def cli(argv, **kwargs):
            if argv[0].endswith('upgrade-server.sh'):
                return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
            return status
        with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
             patch('host_scenario._container_owned', return_value='b'*64), \
             patch('host_scenario.run_checked', side_effect=cli):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'), '100.4.5.6')
            assert error.exception.reason == 'resume_signal_failed'


def test_post_server_reference_failure_distinguishes_status_from_identity_without_resume():
    from host_scenario import _execute
    secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
    for boundary, expected in (('status', 'status-check'), ('identity', 'identity-compare')):
        with TemporaryDirectory() as tmp:
            c = config(tmp)
            c.state.mkdir()
            (c.state / 'config').mkdir()
            (c.state / 'console.log').write_bytes(PREFIX)
            fixture = type('Fixture', (), {'peer_ip': '100.4.5.7', 'server_ip': '192.0.2.1',
                                            'peer_token': 'owned'})()
            events = []
            def status(_config, _fixture, reason):
                events.append(('status', reason))
                if reason == 'reference_after_changed' and boundary == 'status':
                    raise HostGateError(reason) from ValueError(secret)
                return BASE
            def identity(_config, _fixture, ip, filename, mode, reason):
                events.append(('identity', reason, mode))
                if reason == 'reference_after_changed' and boundary == 'identity':
                    raise HostGateError(reason) from ValueError(secret)
            def cli(argv, **kwargs):
                if argv[0].endswith('upgrade-server.sh'):
                    return 'Server migration verified (image, management API, mounts)\nSERVER-CONTAINER-ID: ' + 'b'*64 + '\n'
                raise AssertionError('unexpected command')
            with patch('host_scenario._server_image', side_effect=[(BASE, 'a'*64), (NEW, 'b'*64)]), \
                 patch('host_scenario._peer_status', side_effect=status), \
                 patch('host_scenario._identity', side_effect=identity), \
                 patch('host_scenario.run_checked', side_effect=cli), \
                 patch('host_scenario._verify_cleanup'):
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    _execute(c, lambda _: migrate_server(c, fixture, SerialEvidence(c.state / 'console.log'),
                                                         '100.4.5.6', collector=lambda: None, pause=lambda _: None))
            assert error.exception.reason == 'reference_after_changed'
            assert error.exception.stage == expected
            assert error.exception.__context__ is None
            assert not (c.state / 'config/continue-server-upgrade').exists()
            assert events[:4] == [('status', 'reference_before_invalid'),
                                  ('identity', 'reference_before_invalid', 'baseline'),
                                  ('identity', 'guest_identity_changed', 'compare'),
                                  ('status', 'reference_after_changed')]
            if boundary == 'identity':
                assert events[4] == ('identity', 'reference_after_changed', 'compare')
            else:
                assert len(events) == 4
            result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
            assert result == {'version_upgrade': True, 'server_migration': False,
                              'server_migration_reason': 'reference_after_changed',
                              'server_migration_stage': expected}
            assert secret not in repr(error.exception) + json.dumps(result)


def test_partial_stage_requires_exact_reason_pair_and_surviving_cleanup():
    from host_scenario import _execute
    for reason, stage, expected in (
            ('reference_after_changed', 'status-check', 'status-check'),
            ('reference_after_changed', 'identity-compare', 'identity-compare'),
            ('reference_after_changed', 'arbitrary-secret', None),
            ('reference_after_changed', ['status-check'], None),
            ('reference_after_changed', {'stage': 'status-check'}, None),
            ('server_transition_failed', 'verify_health_api_invalid', 'verify_health_api_invalid'),
            ('server_transition_failed', 'status-check', None),
            ('reference_before_invalid', 'status-check', None),
            ('guest_identity_changed', 'identity-compare', None),
            ('reference_final_changed', 'identity-compare', None)):
        with TemporaryDirectory() as tmp:
            c = config(tmp)
            with patch('host_scenario._verify_cleanup'):
                with unittest.TestCase().assertRaises(HostGateError) as error:
                    _execute(c, lambda _: (_ for _ in ()).throw(HostGateError(reason, cast(Any, stage))))
            result = json.loads((Path(tmp) / 'e2e-result.json').read_text())
            assert result.get('server_migration_stage') == expected
            assert error.exception.stage == expected
            assert result['server_migration_reason'] == reason
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        with patch('host_scenario._verify_cleanup', side_effect=HostGateError('cleanup_failed')):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, lambda _: (_ for _ in ()).throw(
                    HostGateError('reference_after_changed', 'status-check')))
        assert error.exception.stage is None
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'cleanup_failed'}


def test_remaining_tunnel_preserves_fixture_recovery_state():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c.fixture_work.mkdir()
        (c.fixture_work / 'owner-marker').write_text(str(c.fixture_work) + '\n')
        from host_runtime import Fixture
        f = Fixture(c)
        f.started = True
        f.peer_created = True
        with patch('host_runtime._container_owned', side_effect=['b'*64, None]), \
             patch('host_runtime.host_link_exists', return_value=True), \
             patch('host_runtime.run_checked', return_value='') as command:
            assert f._cleanup() is True
        assert c.fixture_work.exists()
        assert not any(call.args[0][0].endswith('stop.sh') for call in command.call_args_list)


def test_foreign_tunnel_replacement_is_never_deleted():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        from host_runtime import Fixture
        f = Fixture(c)
        f.peer_created = True
        with patch('host_runtime._container_owned', return_value='b'*64), \
             patch('host_runtime.host_link_exists', return_value=True), \
             patch('host_runtime.run_checked') as command:
            assert f._cleanup() is True
        assert not any(args[0][:4] == ['ip', 'link', 'del', 'wt0'] for args in command.call_args_list)


def test_cli_dispatches_modes_and_rejects_bad_argv_without_secrets():
    import run_e2e
    with TemporaryDirectory() as tmp:
        for mode, name in ((RunMode.FRESH, 'run_fresh'),
                           (RunMode.CONFFILE, 'run_conffile_upgrade'),
                           (RunMode.VERSION, 'run_version_upgrade')):
            c = config(tmp, mode)
            with patch('run_e2e.RunConfig.from_env', return_value=c), \
                 patch('run_e2e.' + name) as scenario:
                assert run_e2e.main(['x86_64', str(c.image)], {}) == 0
                scenario.assert_called_once_with(c)
        assert run_e2e.main([], {}) == 2


def test_cli_preflight_failure_writes_only_fixed_partial():
    import run_e2e
    with TemporaryDirectory() as tmp:
        secret = 'SYNTHETIC_SECRET'
        with patch('run_e2e.RunConfig.from_env', side_effect=RuntimeError(secret)):
            assert run_e2e.main(['x86_64', 'missing'], {'E2E_RESULT_DIR': tmp,
                                'VERSION_UPGRADE_APK': 'candidate'}) == 1
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'server_transition_failed'}


def test_independent_cleanup_uses_exact_run_id_and_fails_closed():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        c = RunConfig(c.arch, c.image, c.mode, c.candidate_version, c.fixture_version,
                      Path(tmp) / 'nbfixture-123456-x86-64', c.state, c.peer, c.run_id)
        hostile = {'DOCKER_HOST': 'tcp://foreign.invalid:2375',
                   'DOCKER_CONTEXT': 'foreign', 'DOCKER_CONFIG': str(Path(tmp) / 'credentials'),
                   'HTTPS_PROXY': 'http://synthetic-proxy.invalid',
                   'SYNTHETIC_CREDENTIAL': 'synthetic-private-value'}
        with patch.dict('os.environ', hostile), \
             patch('host_scenario.run_checked', side_effect=HostGateError('command_failed')) as command:
            with unittest.TestCase().assertRaises(HostGateError):
                _execute(c, lambda _: {'p2p_connection': True})
            assert command.call_args.kwargs['env'] == {
                'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
                'HOME': str(c.fixture_work.parent), 'LANG': 'C',
                'RUNNER_TEMP': str(c.state.parent), 'GITHUB_RUN_ID': '123456'}
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False, 'server_migration_reason': 'cleanup_failed'}


def test_failed_scenario_still_runs_independent_cleanup_gate():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        with patch('host_scenario._verify_cleanup', side_effect=HostGateError('cleanup_failed')) as verify:
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, lambda _: (_ for _ in ()).throw(HostGateError('client_phase_invalid')))
            verify.assert_called_once_with(c)
            assert error.exception.reason == 'cleanup_failed'
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text())['server_migration_reason'] == 'cleanup_failed'


def test_host_exception_cannot_retain_private_exception_context():
    from host_scenario import _execute
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        def fail(_):
            raise RuntimeError('SYNTHETIC_SECRET')
        with patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError) as error:
                _execute(c, fail)
        assert error.exception.__context__ is None
        assert 'SYNTHETIC_SECRET' not in repr(error.exception)


def test_cleanup_failure_cannot_produce_success_artifact():
    with TemporaryDirectory() as tmp:
        c = config(tmp)
        class BadFixture:
            def __enter__(self):
                raise HostGateError('fixture_start_failed')
            def __exit__(self, *args):
                pass
        with patch('host_scenario.Fixture', return_value=BadFixture()), \
             patch('host_scenario._verify_cleanup'):
            with unittest.TestCase().assertRaises(HostGateError):
                run_version_upgrade(c)
        assert json.loads((Path(tmp) / 'e2e-result.json').read_text()) == {
            'version_upgrade': True, 'server_migration': False,
            'server_migration_reason': 'server_transition_failed'}
