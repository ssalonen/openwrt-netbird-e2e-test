#!/usr/bin/env python3
"""Active Python host compatibility and serial verdict contracts."""
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from host_runtime import HostGateError, RunMode
from host_scenario import SerialEvidence, _simple_final, await_client_prefix
from test_host_scenario import BASE, NEW, PREFIX, config

ROOT = Path(__file__).resolve().parent


def test_launcher_executes_python_cli_without_a_shell_harness():
    with tempfile.TemporaryDirectory():
        result = subprocess.run(['bash', str(ROOT / 'run-e2e.sh')], cwd=ROOT,
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 2
        assert 'usage: run_e2e.py ARCH IMAGE' in result.stderr
        assert 'harness.sh run' not in result.stderr


def test_strict_serial_gate_cannot_promote_a_bad_line_to_pass():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'console.log'
        path.write_bytes(PREFIX.replace(b'UPGRADE-P2P-PASS\n', b'UPGRADE-P2P-PASS\v\n'))
        try:
            await_client_prefix(SerialEvidence(path), BASE, NEW, attempts=1, pause=lambda _: None)
        except HostGateError as error:
            assert error.reason == 'serial_invalid'
        else:
            assert False, 'embedded controls cannot count as proof'


def test_fresh_conffile_and_historical_have_distinct_mode_routes():
    from host_scenario import run_fresh, run_conffile_upgrade, run_version_upgrade
    with tempfile.TemporaryDirectory() as tmp:
        with patch('host_scenario._execute') as execute:
            for mode, route in ((RunMode.FRESH, run_fresh),
                                (RunMode.CONFFILE, run_conffile_upgrade),
                                (RunMode.VERSION, run_version_upgrade)):
                c = config(tmp, mode)
                route(c)
                assert execute.call_args.args[0] == c
        assert execute.call_count == 3


def test_fresh_and_conffile_require_measured_daemon_marker():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'console.log'
        for mode, prefix in ((RunMode.FRESH, b''),
                             (RunMode.CONFFILE, b'CONFFILE-UPGRADE-PASS\n')):
            path.write_bytes(prefix + b'P2P-OVERLAY-PASS\r\n'
                             b'E2E-GUEST-VERSION: 0.84.0\r\nRELAY-OVERLAY-PASS\r\n')
            assert _simple_final(SerialEvidence(path), NEW, mode, collector=lambda: None) == NEW
            path.write_bytes(path.read_bytes().replace(b'0.84.0', b'0.82.0'))
            try:
                _simple_final(SerialEvidence(path), NEW, mode, collector=lambda: None)
            except HostGateError as error:
                assert error.reason == 'final_phase_invalid'
            else:
                assert False, 'wrong measured daemon must fail'


if __name__ == '__main__':
    for test in (test_launcher_executes_python_cli_without_a_shell_harness,
                 test_strict_serial_gate_cannot_promote_a_bad_line_to_pass,
                 test_fresh_conffile_and_historical_have_distinct_mode_routes,
                 test_fresh_and_conffile_require_measured_daemon_marker):
        test()
    print('PASS: Python host NetBird harness contract')
