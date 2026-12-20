#!/usr/bin/env python3
"""Disposable OpenWrt guest scenarios; only fixed diagnostics reach serial."""
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import NoReturn

from guest_checks import GuestFailure, StateSnapshot, installed_package
from guest_status_json import StatusSchemaFailure, decode_status_json, decode_readiness_json
from guest_proof import FetchClass, FetchUnavailable, Transport, prove_nonce

_VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+')
_IP = re.compile(r'100\.[0-9]+\.[0-9]+\.[0-9]+')


def _read(root, name):
    try:
        value = (root / name).read_text().strip()
    except (OSError, UnicodeError):
        raise GuestFailure('payload-invalid') from None
    if not value or '\n' in value or '\r' in value:
        raise GuestFailure('payload-invalid')
    return value


@dataclass(frozen=True)
class GuestConfig:
    root: Path
    disk: Path
    state: Path
    certs: Path
    mode: str
    management_url: str
    peer_ip: str
    port: int
    baseline_version: str | None
    baseline_release: str | None
    candidate_version: str | None
    candidate_release: str | None
    nonces: dict

    @classmethod
    def from_share(cls, root: Path, *, disk=Path('/root/e2e-python-checkpoint'),
                   state=Path('/root/.config/netbird'), certs=Path('/etc/netbird/certs')):
        mode = 'version' if (root / 'version-upgrade').exists() else ('conffile' if (root / 'upgrade-netbird.apk').exists() else 'fresh')
        ip = _read(root, 'peer-ip')
        port = _read(root, 'payload-port')
        url = _read(root, 'management-url')
        if not _IP.fullmatch(ip) or not port.isdecimal() or not 1 <= int(port) <= 65535 or not re.fullmatch(r'https?://[A-Za-z0-9.:-]+', url):
            raise GuestFailure('payload-invalid')
        versions = []
        for name in ('baseline-version', 'baseline-release', 'candidate-version', 'candidate-release'):
            value = _read(root, name) if mode == 'version' else None
            if value is not None and (not (re.fullmatch(r'[0-9]+', value) if 'release' in name else _VERSION.fullmatch(value))):
                raise GuestFailure('package-invalid')
            versions.append(value)
        names = ('p2p-nonce', 'relay-nonce') + (('upgrade-p2p-nonce', 'upgrade-relay-nonce', 'server-p2p-nonce', 'server-relay-nonce') if mode == 'version' else ())
        nonces = {name: _read(root, name) for name in names}
        if len(set(nonces.values())) != len(nonces):
            raise GuestFailure('payload-invalid')
        return cls(root, Path(disk), Path(state), Path(certs), mode, url, ip, int(port), *versions, nonces)


class SystemRunner:
    """External command boundary; never surface subprocess output or argv."""
    def __init__(self, config): self.config = config
    def command(self, *argv, input=None, env=None):
        try:
            subprocess.run(argv, input=input, env=env, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True, timeout=120)
        except (OSError, subprocess.SubprocessError):
            raise GuestFailure('payload-invalid') from None
    def status(self):
        return self.status_json()
    def status_json(self):
        """Read private status bytes with an absolute deadline and hard byte cap."""
        child = None
        data = bytearray()
        good = False
        try:
            child = subprocess.Popen(('netbird', 'status', '--json'), stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
            os.set_blocking(child.stdout.fileno(), False)
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                try:
                    chunk = os.read(child.stdout.fileno(), min(65536, 256 * 1024 + 1 - len(data)))
                except BlockingIOError:
                    time.sleep(0.01)
                    continue
                if not chunk:
                    good = bool(data) and child.wait(timeout=max(0.001, deadline - time.monotonic())) == 0
                    break
                data.extend(chunk)
                if len(data) > 256 * 1024:
                    break
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        finally:
            if child is not None:
                try:
                    if child.poll() is None:
                        child.kill()
                    child.wait()
                except (OSError, subprocess.SubprocessError):
                    good = False
                if child.stdout is not None:
                    child.stdout.close()
        if not good:
            raise GuestFailure('status-transport-invalid')
        return bytes(data)
    def fetch(self, path):
        failure_class = None
        try:
            result = subprocess.run(('timeout', '8', 'wget', '-T', '5', '-qO-',
                f'http://{self.config.peer_ip}:{self.config.port}{path}'),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=10,
                encoding='utf-8')
            return result.stdout.strip()
        except FileNotFoundError:
            failure_class = FetchClass.EXECUTABLE_MISSING
        except subprocess.TimeoutExpired:
            failure_class = FetchClass.PYTHON_DEADLINE
        except subprocess.CalledProcessError as failure:
            # timeout may pass through wget's code: these are possible outcomes only.
            code = failure.returncode
            if type(code) is int:
                failure_class = {
                    124: FetchClass.WRAPPER_DEADLINE_POSSIBLE,
                    125: FetchClass.WRAPPER_FAILURE_POSSIBLE,
                    126: FetchClass.CHILD_UNINVOKABLE_POSSIBLE,
                    127: FetchClass.CHILD_MISSING_POSSIBLE,
                    1: FetchClass.FETCH_GENERIC_POSSIBLE,
                    4: FetchClass.FETCH_CONNECT_OR_TIMEOUT_POSSIBLE,
                    8: FetchClass.FETCH_HTTP_RESPONSE_POSSIBLE,
                }.get(code, FetchClass.OTHER_COMMAND_NONZERO)
            else:
                failure_class = FetchClass.OTHER_COMMAND_NONZERO
        except (OSError, UnicodeError, subprocess.SubprocessError):
            failure_class = FetchClass.DECODE_OR_OTHER
        raise FetchUnavailable(failure_class)
    def sleep(self, seconds): time.sleep(seconds)
    def checksum(self, path):
        try:
            digest = subprocess.run(('sha256sum', str(path)), stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, check=True, timeout=15,
                                    encoding='ascii').stdout.split()[0]
        except (OSError, UnicodeError, subprocess.SubprocessError, IndexError):
            raise GuestFailure('package-invalid') from None
        if not re.fullmatch(r'[0-9a-f]{64}', digest): raise GuestFailure('package-invalid')
        return digest
    def installed(self):
        try: return Path('/lib/apk/db/installed').read_text()
        except (OSError, UnicodeError): raise GuestFailure('package-invalid') from None
    def free_kib(self): return os.statvfs('/').f_bavail * os.statvfs('/').f_frsize // 1024
    def wait(self, path, attempts):
        for _ in range(attempts):
            if path.exists(): return
            self.sleep(2)
        raise GuestFailure('payload-invalid')
    def configure_network(self):
        for args in (('ip','addr','flush','dev','br-lan'), ('ip','addr','add','192.0.2.10/24','dev','br-lan'),
                     ('ip','link','set','br-lan','up'), ('ip','route','replace','default','via','192.0.2.1')):
            self.command(*args)
    def force_relay(self, url):
        self.command('timeout','20','netbird','down')
        self.command('/etc/init.d/netbird','stop')
        try: Path('/var/run/netbird.sock').unlink(missing_ok=True)
        except OSError: raise GuestFailure('payload-invalid') from None
        env = dict(os.environ, NB_STATE_DIR=str(self.config.state), NB_DISABLE_SSH_CONFIG='1',
                   NB_DNS_STATE_FILE='/var/lib/netbird/state.json', NB_FORCE_RELAY='true')
        try:
            self.relay = subprocess.Popen(('/usr/bin/netbird','service','run'), env=env,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError: raise GuestFailure('payload-invalid') from None
        for _ in range(20):
            try:
                subprocess.run(('timeout','3','netbird','status','--check','live'), check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
                break
            except (OSError, subprocess.SubprocessError): self.sleep(1)
        else: raise GuestFailure('payload-invalid')
        self.command('netbird','up','--management-url',url)
    def stop_relay(self):
        self.command('timeout','20','netbird','down')
        self.relay.terminate()
        try: self.relay.wait(timeout=5)
        except subprocess.TimeoutExpired: self.relay.kill()
        try: Path('/var/run/netbird.sock').unlink(missing_ok=True)
        except OSError: raise GuestFailure('payload-invalid') from None
    def reboot(self):
        self.command('sync')
        self.command('reboot')


def _package(config, runner, version, release):
    if installed_package(runner.installed(), 'netbird') != (version, release):
        raise GuestFailure('package-invalid')


def _version_failure(reason, json_category=None, control_subcategory=None) -> NoReturn:
    # Only callers supply source-owned fixed literals and enum members.
    if reason == 'schema-rejected' and json_category is not None:
        if json_category.value == 'control-field-or-state' and control_subcategory is not None:
            print('E2E-CONTROL-SUBCATEGORY: ' + control_subcategory.value, flush=True)
        print('E2E-JSON-CATEGORY: ' + json_category.value, flush=True)
    print('E2E-VERSION-DIAG: ' + reason, flush=True)
    raise GuestFailure('status-versions-invalid')


def _version_observation(runner, *, readiness=False):
    """One read, then one decode; never attach private exception context."""
    json_category = None
    control_subcategory = None
    try:
        raw = runner.status_json()
    except Exception:
        failed = 'read-failed'
    else:
        try:
            status = decode_readiness_json(raw) if readiness else decode_status_json(raw)
        except StatusSchemaFailure as error:
            json_category = error.json_rejection
            control_subcategory = error.control_subcategory
            failed = 'schema-rejected'
        except Exception:
            failed = 'schema-rejected'
        else:
            return status
    # Raising outside both handlers avoids retaining their exceptions in __context__.
    _version_failure(failed, json_category, control_subcategory)


def _versions(runner, expected):
    disconnected = False
    connecting = False
    for _ in range(20):
        status = _version_observation(runner, readiness=True)
        # A validated Connecting observation wins over link/version mismatch.
        connecting = status.daemon_status == 'Connecting'
        disconnected = not (status.management_connected and status.signal_connected)
        if (not connecting and not disconnected and (status.daemon_version, status.cli_version) ==
                (expected, expected)):
            return expected
        if _ < 19:
            runner.sleep(1)
    _version_failure('daemon-connecting' if connecting else
                     'link-not-connected' if disconnected else 'version-mismatch')


def _final_version(runner, expected):
    status = _version_observation(runner)
    if (status.daemon_version, status.cli_version) != (expected, expected):
        _version_failure('version-mismatch')
    return status.daemon_version


def _installed_version(runner):
    try: version, _release = installed_package(runner.installed(), 'netbird')
    except GuestFailure: raise GuestFailure('package-invalid') from None
    return version


def _ip(config, runner, expected=None):
    try: found = decode_status_json(runner.status_json()).own_ip
    except GuestFailure: raise GuestFailure('state-invalid') from None
    if expected is not None and found != expected:
        raise GuestFailure('state-invalid')
    return found


def _proof(config, runner, name, kind, expected_version):
    prove_nonce(runner, peer_ip=config.peer_ip, path='/' + name,
                expected=config.nonces[name], transport=kind,
                expected_version=expected_version, attempts=30)
    print('Connection type: ' + kind.value, flush=True)


def _enroll(config, runner):
    key = _read(config.root, 'setup-key')
    runner.command('/etc/init.d/netbird', 'start')
    runner.command('netbird', 'up', '--setup-key', key, '--management-url', config.management_url)


def _relay(config, runner): runner.force_relay(config.management_url)


def run_fresh(config, runner):
    runner.configure_network()
    _enroll(config, runner)
    expected = _installed_version(runner)
    _versions(runner, expected)
    _proof(config, runner, 'p2p-nonce', Transport.P2P, expected)
    print('P2P-OVERLAY-PASS', flush=True)
    print('RELAY-STOP-BEGIN', flush=True)
    _relay(config, runner)
    _proof(config, runner, 'relay-nonce', Transport.Relayed, expected)
    print('E2E-GUEST-VERSION: ' + _final_version(runner, expected), flush=True)
    print('RELAY-OVERLAY-PASS', flush=True)


def run_conffile_upgrade(config, runner):
    runner.configure_network()
    config.certs.mkdir(parents=True, exist_ok=True)
    config.certs.chmod(0o700)
    pem, key = config.certs / 'device.pem', config.certs / 'device.key'
    pem.write_text('certificate-sentinel\n')
    key.write_text('key-sentinel\n')
    key.chmod(0o600)
    runner.command('apk', 'add', '--allow-untrusted', str(config.root / 'upgrade-netbird.apk'))
    if (pem.read_text() != 'certificate-sentinel\n' or key.read_text() != 'key-sentinel\n'
            or config.certs.stat().st_mode & 0o777 != 0o700 or key.stat().st_mode & 0o777 != 0o600):
        raise GuestFailure('state-invalid')
    print('CONFFILE-UPGRADE-PASS', flush=True)
    _enroll(config, runner)
    expected = _installed_version(runner)
    _versions(runner, expected)
    _proof(config, runner, 'p2p-nonce', Transport.P2P, expected)
    print('P2P-OVERLAY-PASS', flush=True)
    print('RELAY-STOP-BEGIN', flush=True)
    _relay(config, runner)
    _proof(config, runner, 'relay-nonce', Transport.Relayed, expected)
    print('E2E-GUEST-VERSION: ' + _final_version(runner, expected), flush=True)
    print('RELAY-OVERLAY-PASS', flush=True)


def _disk(config):
    config.disk.mkdir(mode=0o700, parents=True, exist_ok=True)
    if config.disk.is_symlink() or config.disk.stat().st_mode & 0o777 != 0o700:
        raise GuestFailure('state-invalid')


def _phase(config, text):
    path = config.disk / 'phase'
    if text is not None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as stream:
            stream.write(text + '\n')
            stream.flush()
            os.fsync(stream.fileno())
    else:
        if path.is_symlink() or path.stat().st_mode & 0o777 != 0o600:
            raise GuestFailure('state-invalid')
        return path.read_text().strip()


def _identity(config, runner):
    apk = config.root / 'upgrade-netbird.apk'
    if not apk.is_file() or apk.is_symlink() or apk.stat().st_size == 0:
        raise GuestFailure('package-invalid')
    return ' '.join((config.baseline_version, config.baseline_release,
                     config.candidate_version, config.candidate_release, runner.checksum(apk)))


def _resume(config, runner):
    phase = _phase(config, None).split(' ')
    if len(phase) != 6 or phase[0] not in ('baseline', 'reboot', 'server') or ' '.join(phase[1:]) != _identity(config, runner):
        raise GuestFailure('state-invalid')
    snapshot = StateSnapshot.load(config.disk / 'state.snapshot')
    snapshot.verify(config.state, migrated=phase[0] != 'baseline')
    return phase[0], snapshot


def run_version_upgrade_guest(config, runner):
    _disk(config)
    if (config.disk / 'phase').exists():
        phase, snapshot = _resume(config, runner)
        # A server checkpoint belongs to the process holding the forced relay.
        # After process loss its Popen handle cannot be safely reconstructed.
        if phase == 'server' and getattr(runner, 'relay', None) is None:
            raise GuestFailure('state-invalid')
    else:
        phase = None
    runner.configure_network()
    if phase is None:
        print('UPGRADE-STAGE: baseline-package', flush=True)
        _package(config, runner, config.baseline_version, config.baseline_release)
        print('UPGRADE-STAGE: baseline-service', flush=True)
        print('UPGRADE-STAGE: baseline-enrollment', flush=True)
        _enroll(config, runner)
        print('UPGRADE-STAGE: baseline-state', flush=True)
        for _ in range(30):
            if (config.state / 'default.json').is_file() and (config.state / 'default.json').stat().st_size: break
            runner.sleep(2)
        else: raise GuestFailure('state-invalid')
        _versions(runner, config.baseline_version)
        snapshot = StateSnapshot.capture(config.state)
        snapshot.save(config.disk / 'state.snapshot')
        ip = _ip(config, runner)
        if not _IP.fullmatch(ip):
            raise GuestFailure('state-invalid')
        (config.disk / 'ip').write_text(ip + '\n')
        (config.disk / 'ip').chmod(0o600)
        _phase(config, 'baseline ' + _identity(config, runner))
        print('E2E-BASELINE-VERSION: ' + config.baseline_version, flush=True)
        print('E2E-BASELINE-IP: ' + ip, flush=True)
        print('UPGRADE-STAGE: baseline-p2p', flush=True)
        _proof(config, runner, 'p2p-nonce', Transport.P2P, config.baseline_version)
        print('UPGRADE-BASELINE-P2P-PASS', flush=True)
        print('UPGRADE-BASELINE-READY', flush=True)
        phase = 'baseline'
    if (config.disk / 'ip').is_symlink() or (config.disk / 'ip').stat().st_mode & 0o777 != 0o600:
        raise GuestFailure('state-invalid')
    ip = (config.disk / 'ip').read_text().strip()
    if not _IP.fullmatch(ip): raise GuestFailure('state-invalid')
    if phase == 'baseline':
        runner.wait(config.root / 'continue-upgrade', 90)
        if (config.root / 'setup-key').exists() or not (config.root / 'upgrade-netbird.apk').is_file():
            raise GuestFailure('payload-invalid')
        if runner.free_kib() < 50000: raise GuestFailure('package-invalid')
        runner.command('apk', 'add', '--allow-untrusted', str(config.root / 'upgrade-netbird.apk'))
        _package(config, runner, config.candidate_version, config.candidate_release)
        snapshot.verify(config.state, migrated=False)
        print('UPGRADE-IN-PLACE-PASS', flush=True)
        runner.command('/etc/init.d/netbird','restart')
        _versions(runner, config.candidate_version)
        snapshot.verify(config.state, migrated=True)
        snapshot.save(config.disk / 'state.snapshot')
        _ip(config, runner, ip)
        print('UPGRADE-IP-PASS', flush=True)
        print('UPGRADE-STATE-PASS', flush=True)
        runner.command('timeout','20','netbird','down')
        runner.command('netbird','up','--management-url',config.management_url)
        _versions(runner, config.candidate_version)
        _ip(config, runner, ip)
        print('UPGRADE-KEYLESS-PASS', flush=True)
        _proof(config, runner, 'upgrade-p2p-nonce', Transport.P2P, config.candidate_version)
        snapshot.verify(config.state, migrated=True)
        print('UPGRADE-P2P-PASS', flush=True)
        print('P2P-OVERLAY-PASS', flush=True)
        _phase(config, 'reboot ' + _identity(config, runner))
        runner.reboot()
        return
    if (config.root / 'setup-key').exists(): raise GuestFailure('payload-invalid')
    _package(config, runner, config.candidate_version, config.candidate_release)
    snapshot.verify(config.state, migrated=True)
    if phase == 'reboot':
        runner.command('/etc/init.d/netbird','start')
        runner.command('netbird','up','--management-url',config.management_url)
        _versions(runner, config.candidate_version)
        _ip(config, runner, ip)
        print('UPGRADE-REBOOT-PASS', flush=True)
        _relay(config, runner)
        _proof(config, runner, 'upgrade-relay-nonce', Transport.Relayed, config.candidate_version)
        _ip(config, runner, ip)
        snapshot.verify(config.state, migrated=True)
        _versions(runner, config.candidate_version)
        print('E2E-CLIENT-VERSION: ' + _final_version(runner, config.candidate_version), flush=True)
        print('UPGRADE-RELAY-PASS', flush=True)
        print('UPGRADE-CLIENT-PHASE-READY', flush=True)
        _phase(config, 'server ' + _identity(config, runner))
    runner.wait(config.root / 'continue-server-upgrade', 90)
    runner.stop_relay()
    runner.command('/etc/init.d/netbird','restart')
    _versions(runner, config.candidate_version)
    runner.command('netbird','up','--management-url',config.management_url)
    _ip(config, runner, ip)
    snapshot.verify(config.state, migrated=True)
    print('UPGRADE-STAGE: server-p2p-proof', flush=True)
    _proof(config, runner, 'server-p2p-nonce', Transport.P2P, config.candidate_version)
    _ip(config, runner, ip)
    snapshot.verify(config.state, migrated=True)
    print('UPGRADE-SERVER-P2P-PASS', flush=True)
    _relay(config, runner)
    print('UPGRADE-STAGE: server-relay-proof', flush=True)
    _proof(config, runner, 'server-relay-nonce', Transport.Relayed, config.candidate_version)
    _ip(config, runner, ip)
    snapshot.verify(config.state, migrated=True)
    print('UPGRADE-SERVER-RELAY-PASS', flush=True)
    print('E2E-GUEST-VERSION: ' + _final_version(runner, config.candidate_version), flush=True)
    print('VERSION-UPGRADE-PASS', flush=True)
    print('RELAY-OVERLAY-PASS', flush=True)


def main(root=Path('/mnt/e2e'), runner=None, *, disk=Path('/root/e2e-python-checkpoint'),
         state=Path('/root/.config/netbird'), certs=Path('/etc/netbird/certs')):
    try:
        config = GuestConfig.from_share(root, disk=disk, state=state, certs=certs)
        runner = runner if runner is not None else SystemRunner(config)
        {'fresh': run_fresh, 'conffile': run_conffile_upgrade,
         'version': run_version_upgrade_guest}[config.mode](config, runner)
    except GuestFailure as error:
        print('FAIL: ' + error.code, file=sys.stderr, flush=True)
        return 1
    except Exception:
        print('FAIL: guest-operation-invalid', file=sys.stderr, flush=True)
        return 1
    return 0

if __name__ == '__main__': sys.exit(main())
