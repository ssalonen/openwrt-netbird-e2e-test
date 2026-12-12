"""Hosted preflight must provision pytest and fail on active Python test failures."""
import os
import subprocess
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parent


def test_preflight_installs_pytest_and_propagates_active_suite_failure(tmp_path):
    workflow = yaml.safe_load((ROOT / '.github/workflows/runner-preflight.yml').read_text())
    steps = workflow['jobs']['harness-contract']['steps']
    validate = next(step for step in steps if step.get('name') == 'Validate harness')
    assert any(step.get('uses', '').startswith('actions/setup-python@')
               for step in steps[:steps.index(validate)])
    assert validate['shell'] == 'bash'

    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    trace = tmp_path / 'commands'
    venv_python = tmp_path / 'venv-python'
    venv_python.write_text('#!/bin/sh\n'
                           'printf "venv %s\\n" "$*" >> "$PREFLIGHT_TRACE"\n'
                           'case " $* " in *" -m pytest "*) exit 37;; esac\n'
                           'exit 0\n')
    venv_python.chmod(0o755)
    python = fake_bin / 'python3'
    python.write_text('#!/bin/sh\n'
                      'printf "python3 %s\\n" "$*" >> "$PREFLIGHT_TRACE"\n'
                      'if [ "$1" = -m ] && [ "$2" = venv ]; then\n'
                      '  mkdir -p "$3/bin"\n'
                      '  cp "$FAKE_VENV_PYTHON" "$3/bin/python"\n'
                      'fi\n'
                      'exit 0\n')
    python.chmod(0o755)
    env = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ['PATH'],
               RUNNER_TEMP=str(tmp_path), PREFLIGHT_TRACE=str(trace),
               FAKE_VENV_PYTHON=str(venv_python))
    result = subprocess.run(['bash', '-c', validate['run']], cwd=ROOT, env=env,
                            text=True, capture_output=True, timeout=30)
    assert result.returncode == 37, result.stderr
    calls = trace.read_text().splitlines()
    assert any(line.startswith('python3 -m venv ') for line in calls)
    assert any(line.startswith('venv -m pip install ') and ' pytest' in line for line in calls)
    assert any(line == 'venv -m pytest' for line in calls)


def test_preflight_runs_unittest_and_harness_in_provisioned_venv_without_global_yaml(tmp_path):
    workflow = yaml.safe_load((ROOT / '.github/workflows/runner-preflight.yml').read_text())
    validate = next(step for step in workflow['jobs']['harness-contract']['steps']
                    if step.get('name') == 'Validate harness')
    fake_bin = tmp_path / 'bin'
    fake_bin.mkdir()
    trace = tmp_path / 'calls'
    venv_python = tmp_path / 'venv-python'
    venv_python.write_text('#!/bin/sh\n'
                           'printf "venv %s\\n" "$*" >> "$PREFLIGHT_TRACE"\n'
                           'exit 0\n')
    venv_python.chmod(0o755)
    system_python = fake_bin / 'python3'
    system_python.write_text('#!/bin/sh\n'
                             'printf "system %s\\n" "$*" >> "$PREFLIGHT_TRACE"\n'
                             'if [ "$1" = -m ] && [ "$2" = venv ]; then\n'
                             '  mkdir -p "$3/bin"\n'
                             '  cp "$FAKE_VENV_PYTHON" "$3/bin/python"\n'
                             '  exit 0\n'
                             'fi\n'
                             'if [ "$1" = -m ] && [ "$2" = compileall ]; then exit 0; fi\n'
                             'echo "system Python lacks yaml" >&2\n'
                             'exit 88\n')
    system_python.chmod(0o755)
    (fake_bin / 'yamllint').write_text('#!/bin/sh\nexit 0\n')
    (fake_bin / 'yamllint').chmod(0o755)
    env = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ['PATH'],
               RUNNER_TEMP=str(tmp_path), PREFLIGHT_TRACE=str(trace),
               FAKE_VENV_PYTHON=str(venv_python))
    result = subprocess.run(['bash', '-c', validate['run']], cwd=ROOT, env=env,
                            text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    calls = trace.read_text().splitlines()
    assert [line for line in calls if line.startswith('venv ')] == [
        'venv -m pip install --disable-pip-version-check pytest PyYAML',
        'venv -m pytest',
        'venv -m unittest discover',
        'venv test_harness.py',
    ]
    assert [line for line in calls if line.startswith('system ')] == [
        f'system -m venv {tmp_path}/netbird-preflight-venv',
        'system -m compileall -q .',
    ]
