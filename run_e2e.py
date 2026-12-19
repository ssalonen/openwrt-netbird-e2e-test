"""CLI route for the isolated host coordinator."""
import os
import json
import sys
from pathlib import Path

from host_runtime import HostGateError, RunConfig, RunMode
from host_scenario import run_fresh, run_conffile_upgrade, run_version_upgrade


def main(argv=None, env=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    if len(argv) != 2:
        print('usage: run_e2e.py ARCH IMAGE', file=sys.stderr)
        return 2
    try:
        config = RunConfig.from_env(argv[0], Path(argv[1]), env)
    except Exception:
        # Preflight has no RunConfig yet; produce the same fail-closed shape.
        directory = env.get('E2E_RESULT_DIR')
        if directory:
            try:
                destination = Path(directory) / 'e2e-result.json'
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(json.dumps({
                    'version_upgrade': bool(env.get('VERSION_UPGRADE_APK')),
                    'server_migration': False,
                    'server_migration_reason': 'server_transition_failed'}) + '\n')
            except OSError:
                pass
        print('E2E failed: host_preflight_failed', file=sys.stderr)
        return 1
    try:
        {RunMode.FRESH: run_fresh, RunMode.CONFFILE: run_conffile_upgrade,
         RunMode.VERSION: run_version_upgrade}[config.mode](config)
    except HostGateError as error:
        print('E2E failed: ' + error.reason +
              ((' (stage: ' + error.stage + ')') if error.stage else ''), file=sys.stderr)
        return 1
    except Exception:
        print('E2E failed: host_operation_failed', file=sys.stderr)
        return 1
    print('PASS: NetBird enrollment, P2P overlay nonce, and forced-relay overlay nonce')
    return 0


if __name__ == '__main__':
    sys.exit(main())
