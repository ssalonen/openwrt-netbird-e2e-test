"""Owned, disposable host resources for the Python NetBird E2E coordinator.

This module does not run the scenario. External commands are bounded and their
output is never included in public exceptions or diagnostic strings.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import platform
import re
import secrets
import select
import shlex
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Mapping, Sequence

ROOT = Path(__file__).resolve().parent
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
HEX40 = re.compile(r"[a-f0-9]{40}\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
RUN_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9-]{0,9}\Z")


class HostGateError(Exception):
    def __init__(self, reason: str, stage: str | None = None):
        self.reason = reason
        self.stage = stage
        super().__init__(reason if stage is None else f"{stage}:{reason}")


class ResourceCleanupError(HostGateError):
    def __init__(self):
        super().__init__('cleanup_failed')


class RunMode(Enum):
    FRESH = 'fresh'
    CONFFILE = 'conffile'
    VERSION = 'version'


def run_checked(argv: Sequence[str], *, env: Mapping[str, str] | None = None,
                timeout: int = 30, capture_private: bool = True) -> str:
    """No shell; discard stdout unless a caller explicitly needs private data.

    Never chain an untrusted subprocess exception: `from None` still retains
    the original secret-bearing exception in __context__.
    """
    failed = False
    output = ''
    try:
        result = subprocess.run(list(argv), env=dict(env) if env is not None else None,
                                timeout=timeout, check=False, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True)
        failed = result.returncode != 0
        if capture_private:
            output = result.stdout
    except (OSError, subprocess.SubprocessError):
        failed = True
    if failed:
        raise HostGateError('command_failed')
    return output


def host_link_exists(name: str) -> bool:
    """Existence probe: a nonzero ip exit is expected, not a gate failure."""
    failed = False
    try:
        result = subprocess.run(['ip', 'link', 'show', name], stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=5, check=False)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        failed = True
    if failed:
        raise HostGateError('link_probe_failed')
    return False


def _private_write(path: Path, value: str) -> None:
    with path.open('w', encoding='utf-8') as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(value + '\n')


def _owned(work: Path) -> bool:
    try:
        return (work.is_dir() and not work.is_symlink() and
                (work / 'owner-marker').is_file() and
                (work / 'owner-marker').read_text() == str(work) + '\n')
    except OSError:
        return False


def _unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON field')
        obj[key] = value
    return obj


@dataclass(frozen=True)
class RunConfig:
    arch: str
    image: Path
    mode: RunMode
    candidate_version: str
    fixture_version: str
    fixture_work: Path
    state: Path
    peer: str
    run_id: str
    upgrade_apk: Path | None = None
    base_commit: str | None = None
    base_release: str | None = None
    candidate_release: str | None = None
    candidate_sha256: str | None = None

    @classmethod
    def from_env(cls, arch: str, image: Path, env: Mapping[str, str]) -> RunConfig:
        # All validation precedes any external command or resource acquisition.
        if arch not in ('x86_64', 'arm64'):
            raise HostGateError('invalid_architecture')
        native = platform.machine()
        if native != {'x86_64': 'x86_64', 'arm64': 'aarch64'}[arch]:
            raise HostGateError('architecture_mismatch')
        if os.geteuid() != 0:
            raise HostGateError('root_required')
        image = Path(image)
        if not image.is_file() or image.stat().st_size == 0:
            raise HostGateError('image_missing')
        candidate = env.get('NETBIRD_TEST_VERSION', '')
        if not VERSION.fullmatch(candidate):
            raise HostGateError('candidate_version_invalid')
        version_apk = env.get('VERSION_UPGRADE_APK', '')
        conffile_apk = env.get('CONFFILE_UPGRADE_APK', '')
        if version_apk and conffile_apk:
            raise HostGateError('modes_conflict')
        mode = RunMode.VERSION if version_apk else RunMode.CONFFILE if conffile_apk else RunMode.FRESH
        upgrade_apk = Path(version_apk or conffile_apk) if mode != RunMode.FRESH else None
        if upgrade_apk and (not upgrade_apk.is_file() or upgrade_apk.stat().st_size == 0):
            raise HostGateError('candidate_apk_missing')
        fixture_version = candidate  # Ambient BASELINE_VERSION is never a fixture selector.
        base_commit = base_release = candidate_release = candidate_sha = None
        if mode == RunMode.VERSION:
            try:
                provenance = json.loads((image.parent / 'provenance.json').read_text(), object_pairs_hook=_unique_json)
                selection = json.loads((image.parent / 'selection.json').read_text(), object_pairs_hook=_unique_json)
                selected_fields = {
                    'base_sha': 'base_commit', 'head_sha': 'pr_commit',
                    'live_master_sha': 'live_master_sha', 'before_source': 'before_source',
                    'base_version': 'base_package_version', 'base_release': 'base_package_release',
                    'candidate_version': 'netbird_package_version',
                    'candidate_release': 'netbird_package_release',
                }
                selection_matches = (selection['mode'] == 'version_upgrade' and
                                     all(selection[key] == provenance[value]
                                         for key, value in selected_fields.items()))
                base_commit = provenance['base_commit']
                fixture_version = provenance['base_package_version']
                base_release = str(provenance['base_package_release'])
                candidate_release = str(provenance['netbird_package_release'])
                candidate_sha = provenance['upgrade_apk_sha256']
                valid = (selection_matches and HEX40.fullmatch(base_commit)
                         and HEX40.fullmatch(selection['head_sha'])
                         and VERSION.fullmatch(fixture_version)
                         and tuple(map(int, fixture_version.split('.'))) < tuple(map(int, candidate.split('.')))
                         and provenance['arch'] == arch
                         and provenance['before_source'] in ('live_master', 'explicit')
                         and HEX40.fullmatch(provenance['live_master_sha'])
                         and ((base_commit == provenance['live_master_sha'])
                              == (provenance['before_source'] == 'live_master'))
                         and HEX64.fullmatch(provenance['baseline_apk_sha256'])
                         and HEX64.fullmatch(provenance['baked_baseline_apk_sha256'])
                         and provenance['guest_image']['sha256'] == hashlib.sha256(image.read_bytes()).hexdigest()
                         and provenance['netbird_apk_sha256'] == candidate_sha
                         and provenance['netbird_package_version'] == candidate
                         and base_release.isdecimal() and candidate_release.isdecimal()
                         and HEX64.fullmatch(candidate_sha))
            except (OSError, ValueError, KeyError, TypeError):
                valid = False
            if not valid:
                raise HostGateError('upgrade_provenance_invalid')
            if hashlib.sha256(upgrade_apk.read_bytes()).hexdigest() != candidate_sha:
                raise HostGateError('candidate_apk_mismatch')
        github_id = env.get('GITHUB_RUN_ID', 'local')
        if not re.fullmatch(r'[a-zA-Z0-9-]{1,48}', github_id):
            raise HostGateError('run_id_invalid')
        run_id = 'e2e' + github_id[-6:]
        if not RUN_ID.fullmatch(run_id):
            raise HostGateError('run_id_invalid')
        root = Path(env.get('RUNNER_TEMP') or env.get('TMPDIR') or '/tmp').resolve()
        fixture_work = root / f'nbfixture-{github_id}-{arch.replace("_", "-")}'
        return cls(arch, image, mode, candidate, fixture_version, fixture_work,
                   root / run_id, f'nbref-{run_id}', run_id, upgrade_apk,
                   base_commit, base_release, candidate_release, candidate_sha)


def _qemu_identity(pid: int, config: RunConfig, *, proc_root: Path = Path('/proc')) -> bool:
    """Trust a PID only when its live executable and exact VM paths match."""
    try:
        proc = proc_root / str(pid)
        executable = os.readlink(proc / 'exe')
        data = (proc / 'cmdline').read_bytes()
        if not data.endswith(b'\0'):
            return False
        args = [item.decode('utf-8') for item in data[:-1].split(b'\0')]
        expected = 'qemu-system-x86_64' if config.arch == 'x86_64' else 'qemu-system-aarch64'
        if Path(executable).name != expected or not args or Path(args[0]).name != expected:
            return False
        required = {
            '-drive': f'file={config.state / "disk.img"},format=raw,if=virtio',
            '-chardev': f'socket,id=s0,path={config.state / "serial.sock"},server=on,wait=off',
            '-pidfile': str(config.state / 'qemu.pid'),
        }
        return all(args.count(flag) == 1 and args[args.index(flag) + 1] == value
                   for flag, value in required.items())
    except (OSError, UnicodeError, IndexError, ValueError):
        return False


def _pidfd_poll():
    return select.poll()


def _close_pidfd(fd: int) -> None:
    os.close(fd)


def _terminate_owned_qemu(pid: int, config: RunConfig) -> bool:
    """Pin identity before inspection; never signal a recycled numeric PID."""
    fd = None
    success = False
    try:
        fd = os.pidfd_open(pid, 0)
        watcher = _pidfd_poll()
        watcher.register(fd, select.POLLIN | select.POLLERR | select.POLLHUP)
        if not watcher.poll(0) and _qemu_identity(pid, config) and not watcher.poll(0):
            signal.pidfd_send_signal(fd, signal.SIGTERM, None)
            events = watcher.poll(5000)
            success = any(number == fd and mask & select.POLLIN and not mask & (select.POLLERR | select.POLLNVAL)
                          for number, mask in events)
    except (OSError, ValueError, AttributeError):
        success = False
    finally:
        if fd is not None:
            try:
                _close_pidfd(fd)
            except OSError:
                success = False
    return success


def _firewall_rules(config: RunConfig) -> tuple[list[str], ...]:
    gateway = 'gw-' + config.run_id
    comment = 'openwrt-netbird-e2e-' + config.run_id
    return (
        ['iptables', '-t', 'nat', '-A', 'POSTROUTING', '-s', '192.0.2.0/24', '-m', 'comment', '--comment', comment, '-j', 'MASQUERADE'],
        ['iptables', '-A', 'FORWARD', '-i', gateway, '-m', 'comment', '--comment', comment, '-j', 'ACCEPT'],
        ['iptables', '-A', 'FORWARD', '-o', gateway, '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-m', 'comment', '--comment', comment, '-j', 'ACCEPT'],
    )


def _rule_lines(text: str) -> list[list[str]]:
    lines = []
    for line in text.splitlines():
        if line.startswith('-A '):
            try:
                lines.append(shlex.split(line))
            except ValueError:
                raise HostGateError('firewall_inventory_invalid') from None
    return lines


def _rule_collision(text: str, config: RunConfig) -> bool:
    lines = _rule_lines(text)
    tag = 'openwrt-netbird-e2e-' + config.run_id
    gateway = 'gw-' + config.run_id
    return any(tag in rule or
               (rule[:2] == ['-A', 'POSTROUTING'] and
                any(rule[i:i+2] == ['-s', '192.0.2.0/24']
                    for i in range(len(rule) - 1))
                and rule[-2:] == ['-j', 'MASQUERADE']) or
               (rule[:2] == ['-A', 'FORWARD'] and
                any(rule[i:i+2] in (['-i', gateway], ['-o', gateway])
                    for i in range(len(rule) - 1))) for rule in lines)


def _rule_present(text: str, config: RunConfig, index: int) -> bool:
    rule = _firewall_rules(config)[index]
    expected = rule[4:] if rule[1:4] == ['-t', 'nat', '-A'] else rule[2:]
    # iptables-save serializes conntrack states in its own order. Normalize
    # only that argument; every other token (including the owner tag) must match.
    def canonical(tokens: list[str]) -> list[str]:
        tokens = tokens.copy()
        for position, token in enumerate(tokens[:-1]):
            if token == '--ctstate':
                tokens[position + 1] = ','.join(sorted(tokens[position + 1].split(',')))
        return tokens
    target = canonical(['-A', *expected])
    return any(canonical(line) == target for line in _rule_lines(text))


def _link_present(text: str, name: str) -> bool:
    return bool(re.search(r'(?:^|\n)(?:\d+: )?' + re.escape(name) + r'[:@]', text))


def _container_owned(config: RunConfig, name: str, token: str) -> str | None:
    """Resolve a mutable name once; validate owner only on immutable Docker ID."""
    env = fixture_command_env(config)
    names = run_checked(['docker', 'ps', '-a', '--format', '{{.Names}}'],
                        env=env, timeout=10).splitlines()
    if name not in names:
        return None
    container_id = run_checked(['docker', 'inspect', '-f', '{{.Id}}', name],
                               env=env, timeout=10).strip()
    if not HEX64.fullmatch(container_id):
        raise HostGateError('container_identity_invalid')
    label = run_checked(['docker', 'inspect', '-f', '{{index .Config.Labels "netbird.e2e.owner"}}', container_id],
                        env=env, timeout=10)
    if label.strip() != token:
        raise HostGateError('container_ownership_mismatch')
    return container_id


def fixture_command_env(config: RunConfig, **explicit: str) -> dict[str, str]:
    """Keep fixture subprocesses independent of caller credentials and mode flags."""
    return {'PATH': '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'HOME': str(config.fixture_work.parent), 'LANG': 'C', **explicit}


class Fixture:
    """Own the upstream server and host-network reference peer only."""
    def __init__(self, config: RunConfig):
        self.config = config
        self.started = False
        self.peer_created = False
        self.peer_token = secrets.token_hex(16)
        self.peer_ip = ''
        self.server_ip = ''

    def __enter__(self) -> Fixture:
        c = self.config
        if c.fixture_work.exists():
            raise HostGateError('fixture_already_exists')
        if host_link_exists('wt0'):
            raise HostGateError('preexisting_tunnel')
        if c.peer in run_checked(['docker', 'ps', '-a', '--format', '{{.Names}}'],
                                 env=fixture_command_env(c), timeout=10).splitlines():
            raise HostGateError('reference_peer_collision')
        failure: HostGateError | None = None
        try:
            self._acquire()
        except Exception as exc:
            failure = exc if isinstance(exc, HostGateError) else HostGateError('fixture_acquisition_failed')
        if failure is not None:
            if self._cleanup():
                raise ResourceCleanupError()
            raise failure
        return self

    def _acquire(self) -> None:
        c = self.config
        env = fixture_command_env(
            c, FIXTURE_ROOT=str(c.fixture_work.parent), FIXTURE_RUN_ID=c.fixture_work.name,
            NETBIRD_FIXTURE_REF='v' + c.fixture_version,
            NETBIRD_SERVER_VERSION=c.fixture_version)
        # start.sh may fail after writing its marker: treat that marker as owned.
        failed = False
        try:
            run_checked([str(ROOT / 'fixtures/upstream/start.sh')], env=env, timeout=300,
                        capture_private=False)
        except HostGateError:
            failed = True
        self.started = _owned(c.fixture_work)
        if failed or not self.started:
            raise HostGateError('fixture_start_failed')
        route = run_checked(['ip', 'route', 'get', '1.1.1.1'], timeout=10)
        match = re.search(r'\bsrc ([0-9]+(?:\.[0-9]+){3})(?:\s|$)', route)
        if not match or any(int(part) > 255 for part in match[1].split('.')):
            raise HostGateError('server_ip_missing')
        self.server_ip = match[1]
        run_checked([str(ROOT / 'fixtures/upstream/bootstrap.sh'), str(c.fixture_work / 'state')],
                    env=fixture_command_env(c, NETBIRD_URL='http://' + self.server_ip),
                    timeout=180, capture_private=False)
        state = c.fixture_work / 'state'
        if not (state / 'pat').is_file() or not (state / 'setup-key').is_file():
            raise HostGateError('fixture_credentials_missing')
        (c.fixture_work / 'reference-data').mkdir(mode=0o700)
        # Mark attempted creation before Docker: a failed run may leave a container.
        self.peer_created = True
        run_checked(['docker', 'run', '-d', '--name', c.peer, '--hostname', c.peer,
                     '--label', 'netbird.e2e.owner=' + self.peer_token,
                     '--network', 'host', '--privileged', '--device', '/dev/net/tun',
                     '--mount', f'type=bind,src={state / "setup-key"},dst=/run/secrets/netbird-setup-key,readonly',
                     '--mount', f'type=bind,src={c.fixture_work / "reference-data"},dst=/var/lib/netbird',
                     '-e', 'NB_SETUP_KEY_FILE=/run/secrets/netbird-setup-key',
                     '-e', 'NB_MANAGEMENT_URL=http://' + self.server_ip,
                     'netbirdio/netbird:' + c.fixture_version], env=fixture_command_env(c),
                    timeout=120, capture_private=False)
        peer_id = _container_owned(c, c.peer, self.peer_token)
        if peer_id is None:
            raise HostGateError('reference_peer_missing')
        for attempt in range(60):
            try:
                status = run_checked(['docker', 'exec', peer_id, 'netbird', 'status'],
                                     env=fixture_command_env(c), timeout=15)
            except HostGateError:
                # A newly started daemon may not answer yet; discard private output.
                status = ''
            if 'Management: Connected' in status and 'Signal: Connected' in status:
                ip = re.findall(r'\bNetBird IP: (100(?:\.[0-9]{1,3}){3})\b', status)
                versions = re.findall(r'^\s*Daemon version: ([0-9]+\.[0-9]+\.[0-9]+)\s*$', status, re.M)
                if len(ip) != 1 or len(versions) != 1 or versions[0] != c.fixture_version:
                    raise HostGateError('reference_identity_invalid')
                self.peer_ip = ip[0]
                return
            if attempt < 59:
                time.sleep(2)
        raise HostGateError('reference_enrollment_failed')

    def _cleanup(self) -> bool:
        c = self.config
        failed = False
        preserve_fixture = False
        if self.peer_created:
            try:
                own_peer = _container_owned(c, c.peer, self.peer_token)
            except HostGateError:
                own_peer = False
                failed = True
                preserve_fixture = True
            if own_peer:
                for args in (['docker', 'exec', own_peer, 'netbird', 'down'],
                             ['docker', 'rm', '-f', own_peer]):
                    try:
                        run_checked(args, env=fixture_command_env(c), timeout=30,
                                    capture_private=False)
                    except HostGateError:
                        failed = True
                try:
                    if _container_owned(c, c.peer, self.peer_token):
                        preserve_fixture = True
                        failed = True
                except HostGateError:
                    preserve_fixture = True
                    failed = True
                # An owned `netbird down` must remove its own tunnel. A link
                # looked up by name after shutdown may be a foreign replacement;
                # never delete it. Retain fixture state when a tunnel remains
                # so an abnormal shutdown can be diagnosed safely.
                try:
                    if host_link_exists('wt0'):
                        failed = True
                        preserve_fixture = True
                except HostGateError:
                    failed = True
                    preserve_fixture = True
        if self.started and _owned(c.fixture_work) and not preserve_fixture:
            try:
                run_checked([str(ROOT / 'fixtures/upstream/stop.sh'), str(c.fixture_work)],
                            env=fixture_command_env(c), timeout=120, capture_private=False)
            except HostGateError:
                failed = True
        if self.started and c.fixture_work.exists():
            failed = True
        if self.peer_created:
            try:
                names = run_checked(['docker', 'ps', '-a', '--format', '{{.Names}}'],
                                    env=fixture_command_env(c), timeout=10).splitlines()
                if c.peer in names or host_link_exists('wt0'):
                    failed = True
            except HostGateError:
                failed = True
        return failed

    def __exit__(self, _type, _value, _tb) -> None:
        if self._cleanup():
            raise ResourceCleanupError()


class GuestVM:
    """Single TAP guest, 9p config, per-run namespace/NAT with reverse teardown."""
    def __init__(self, config: RunConfig, *, setup_key: str, management_url: str,
                 peer_ip: str, peer_port: int = 18080):
        self.config = config
        self.setup_key = setup_key
        self.management_url = management_url
        self.peer_ip = peer_ip
        self.peer_port = peer_port
        self.payload_token = secrets.token_hex(16)
        self.owned: list[str] = []
        self.forwarding = ''
        self.serial_collector: subprocess.Popen | None = None
        self.qemu_started = False

    def __enter__(self) -> GuestVM:
        c = self.config
        if c.state.exists():
            raise HostGateError('state_already_exists')
        if not re.fullmatch(r'https?://[A-Za-z0-9.-]+(?::[0-9]+)?', self.management_url):
            raise HostGateError('management_url_invalid')
        if not re.fullmatch(r'100(?:\.[0-9]{1,3}){3}', self.peer_ip):
            raise HostGateError('peer_ip_invalid')
        failure: HostGateError | None = None
        try:
            self._acquire()
        except Exception as exc:
            failure = exc if isinstance(exc, HostGateError) else HostGateError('vm_acquisition_failed')
        if failure is not None:
            if self._cleanup():
                raise ResourceCleanupError()
            raise failure
        return self

    def _cmd(self, argv: Sequence[str], timeout: int = 30) -> str:
        env = fixture_command_env(self.config) if argv[0] == 'docker' else None
        return run_checked(argv, env=env, timeout=timeout, capture_private=True)

    def _acquire(self) -> None:
        c = self.config
        ns = 'nbqemu-' + c.run_id
        gateway = 'gw-' + c.run_id
        payload = 'nbpayload-' + c.run_id
        if ns in self._cmd(['ip', 'netns', 'list']).split():
            raise HostGateError('namespace_already_exists')
        if _link_present(self._cmd(['ip', '-o', 'link', 'show']), gateway):
            raise HostGateError('gateway_collision')
        if payload in self._cmd(['docker', 'ps', '-a', '--format', '{{.Names}}']).splitlines():
            raise HostGateError('payload_collision')
        if _rule_collision(self._cmd(['iptables-save']), c):
            raise HostGateError('firewall_collision')
        c.state.mkdir(mode=0o700)
        self.owned.append('state')
        config = c.state / 'config'
        config.mkdir(mode=0o700)
        payload_dir = c.state / 'payload'
        payload_dir.mkdir(mode=0o700)
        unpack_failed = False
        try:
            with gzip.open(c.image, 'rb') as source, (c.state / 'disk.img').open('wb') as target:
                shutil.copyfileobj(source, target)
        except (OSError, EOFError):
            unpack_failed = True
        if unpack_failed:
            raise HostGateError('image_unpack_failed')
        for name in ('guest_e2e.py', 'guest_checks.py', 'guest_proof.py', 'guest_status_json.py'):
            shutil.copyfile(ROOT / name, config / name)
        _private_write(config / 'setup-key', self.setup_key)
        _private_write(config / 'management-url', self.management_url)
        _private_write(config / 'peer-ip', self.peer_ip)
        _private_write(config / 'payload-port', str(self.peer_port))
        if c.upgrade_apk:
            shutil.copyfile(c.upgrade_apk, config / 'upgrade-netbird.apk')
        if c.mode == RunMode.VERSION:
            (config / 'version-upgrade').touch()
            for name, value in (('baseline-version', c.fixture_version), ('baseline-release', c.base_release),
                                ('candidate-version', c.candidate_version), ('candidate-release', c.candidate_release)):
                _private_write(config / name, value)
        # Distinct proof payloads plus a discard-only warm-up.
        for name in ('p2p', 'relay', 'upgrade-p2p', 'upgrade-relay',
                     'server-p2p', 'server-relay', 'warmup'):
            nonce = secrets.token_hex(24)
            _private_write(payload_dir / (name + '-nonce'), nonce)
            if name != 'warmup':
                _private_write(config / (name + '-nonce'), nonce)
        self.owned.append('namespace')  # command failure may follow creation
        self._cmd(['ip', 'netns', 'add', ns])
        for args in (['ip', '-n', ns, 'link', 'set', 'lo', 'up'],
                     ['ip', '-n', ns, 'link', 'add', 'br0', 'type', 'bridge'],
                     ['ip', '-n', ns, 'link', 'set', 'br0', 'up'],
                     ['ip', '-n', ns, 'tuntap', 'add', 'dev', 'tap0', 'mode', 'tap'],
                     ['ip', '-n', ns, 'link', 'set', 'tap0', 'master', 'br0'],
                     ['ip', '-n', ns, 'link', 'set', 'tap0', 'up']):
            self._cmd(args)
        self.owned.append('gateway')  # partial veth add can fail after creation
        self._cmd(['ip', 'link', 'add', gateway, 'type', 'veth', 'peer', 'name', 'gw0'])
        for args in (['ip', 'addr', 'add', '192.0.2.1/24', 'dev', gateway],
                     ['ip', 'link', 'set', gateway, 'up'],
                     ['ip', 'link', 'set', 'gw0', 'netns', ns],
                     ['ip', '-n', ns, 'link', 'set', 'gw0', 'master', 'br0'],
                     ['ip', '-n', ns, 'link', 'set', 'gw0', 'up']):
            self._cmd(args)
        self.forwarding = self._cmd(['sysctl', '-n', 'net.ipv4.ip_forward']).strip()
        if self.forwarding not in ('0', '1'):
            raise HostGateError('forwarding_state_invalid')
        self.owned.append('forwarding')
        self._cmd(['sysctl', '-w', 'net.ipv4.ip_forward=1'])
        rules = _firewall_rules(c)
        for index, rule in enumerate(rules):
            self.owned.append('rule' + str(index))  # failed CLI can leave rule installed
            self._cmd(rule)
        self.owned.append('payload')  # a failed Docker run may still create it
        self._cmd(['docker', 'run', '-d', '--rm', '--name', payload,
                   '--label', 'netbird.e2e.owner=' + self.payload_token,
                   '--network', 'container:' + c.peer,
                   '--mount', f'type=bind,src={payload_dir},dst=/payload,readonly',
                   'python:3.12-alpine', 'python3', '-m', 'http.server', str(self.peer_port),
                   '--bind', '0.0.0.0', '--directory', '/payload'])
        qemu = 'qemu-system-x86_64' if c.arch == 'x86_64' else 'qemu-system-aarch64'
        machine = ['-enable-kvm'] if c.arch == 'x86_64' else ['-machine', 'virt,accel=tcg', '-cpu', 'cortex-a53', '-bios', '/usr/share/AAVMF/AAVMF_CODE.fd']
        smp = '2' if c.arch == 'x86_64' else '1'
        self.owned.append('qemu')  # the daemon can start before CLI returns
        self._cmd(['ip', 'netns', 'exec', ns, qemu, *machine, '-display', 'none',
                   '-m', '1024', '-smp', smp, '-device', 'virtio-rng-pci',
                   '-drive', f'file={c.state / "disk.img"},format=raw,if=virtio',
                   '-fsdev', f'local,id=e2e,path={config},security_model=none,readonly=on',
                   '-device', 'virtio-9p-pci,fsdev=e2e,mount_tag=netbirdcfg',
                   '-netdev', 'tap,id=n0,ifname=tap0,script=no,downscript=no',
                   '-device', 'virtio-net-pci,netdev=n0',
                   '-chardev', f'socket,id=s0,path={c.state / "serial.sock"},server=on,wait=off',
                   '-serial', 'chardev:s0', '-pidfile', str(c.state / 'qemu.pid'), '-daemonize'], timeout=120)
        self.qemu_started = True

    def start_serial_collector(self, *, timeout: int = 1200) -> None:
        """Collect only to a private per-run log; phase parser owns diagnostics."""
        if 'qemu' not in self.owned or self.serial_collector is not None:
            raise HostGateError('collector_state_invalid')
        if not 1 <= timeout <= 3600:
            raise HostGateError('collector_timeout_invalid')
        c = self.config
        failed = False
        try:
            self.serial_collector = subprocess.Popen(
                ['python3', str(ROOT / 'serial-console.py'), str(c.state / 'serial.sock'),
                 str(c.state / 'console.log')],
                env=os.environ.copy() | {'SERIAL_TIMEOUT': str(timeout)},
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            failed = True
        if failed:
            raise HostGateError('collector_start_failed')

    def _cleanup(self) -> bool:
        c = self.config
        ns = 'nbqemu-' + c.run_id
        gateway = 'gw-' + c.run_id
        failed = False
        preserve_vm = False
        if self.serial_collector is not None:
            try:
                self.serial_collector.terminate()
                self.serial_collector.wait(timeout=10)
            except (OSError, subprocess.SubprocessError):
                failed = True
        if 'qemu' in self.owned:
            pidfile = c.state / 'qemu.pid'
            if pidfile.is_file() and not pidfile.is_symlink():
                try:
                    pid = int(pidfile.read_text().strip())
                    preserve_vm = pid <= 1 or not _terminate_owned_qemu(pid, c)
                except (OSError, ValueError):
                    preserve_vm = True
            else:
                preserve_vm = True
            if preserve_vm:
                failed = True  # Never erase disk/namespace when VM identity is uncertain.
        if 'payload' in self.owned:
            name = 'nbpayload-' + c.run_id
            try:
                payload_id = _container_owned(c, name, self.payload_token)
                if payload_id:
                    self._cmd(['docker', 'rm', '-f', payload_id])
                # A replacement by the same name must not make cleanup pass
                # or permit deleting the mounted guest state.
                if _container_owned(c, name, self.payload_token):
                    preserve_vm = True
                    failed = True
            except HostGateError:
                preserve_vm = True
                failed = True
        for index in reversed(range(3)):
            if 'rule' + str(index) not in self.owned:
                continue
            rule = _firewall_rules(c)[index]
            delete = rule.copy()
            delete[3 if rule[1] == '-t' else 1] = '-D'
            try:
                if _rule_present(self._cmd(['iptables-save']), c, index):
                    self._cmd(delete)
            except HostGateError:
                failed = True
        if 'forwarding' in self.owned:
            try:
                self._cmd(['sysctl', '-w', 'net.ipv4.ip_forward=' + self.forwarding])
                if self._cmd(['sysctl', '-n', 'net.ipv4.ip_forward']).strip() != self.forwarding:
                    failed = True
            except HostGateError:
                failed = True
        if 'gateway' in self.owned:
            try:
                if _link_present(self._cmd(['ip', '-o', 'link', 'show']), gateway):
                    self._cmd(['ip', 'link', 'del', gateway])
            except HostGateError:
                failed = True
        if 'namespace' in self.owned and not preserve_vm:
            try:
                if ns in self._cmd(['ip', 'netns', 'list']).split():
                    self._cmd(['ip', 'netns', 'del', ns])
            except HostGateError:
                failed = True
        if 'state' in self.owned and not preserve_vm:
            try:
                shutil.rmtree(c.state)
            except OSError:
                failed = True
        # Read each named resource back independently; an unavailable probe
        # fails closed rather than skipping later checks. The independent
        # verify-cleanup.sh remains a second gate at the coordinator level.
        if 'state' in self.owned and c.state.exists():
            failed = True
        checks = []
        if 'namespace' in self.owned:
            checks.append((['ip', 'netns', 'list'], lambda text: ns in text.split()))
        if 'gateway' in self.owned:
            checks.append((['ip', '-o', 'link', 'show'],
                           lambda text: bool(re.search(r'(?:^|\n)(?:\d+: )?' + re.escape(gateway) + r'[:@]', text))))
        if 'payload' in self.owned:
            checks.append((['docker', 'ps', '-a', '--format', '{{.Names}}'],
                           lambda text: ('nbpayload-' + c.run_id) in text.splitlines()))
        if any(x.startswith('rule') for x in self.owned):
            checks.append((['iptables-save'], lambda text: ('openwrt-netbird-e2e-' + c.run_id) in text))
        for args, leaked in checks:
            try:
                if leaked(self._cmd(args)):
                    failed = True
            except HostGateError:
                failed = True
        return failed

    def __exit__(self, _type, _value, _tb) -> None:
        if self._cleanup():
            raise ResourceCleanupError()
