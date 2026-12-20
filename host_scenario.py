"""Readable host E2E phases; every public error and artifact uses fixed codes."""
from __future__ import annotations

import json
import os
import re
import sys
import time
from functools import lru_cache
from dataclasses import dataclass
from pathlib import Path

from host_runtime import (ROOT, Fixture, GuestVM, HostGateError, RunConfig,
                          RunMode, HEX64, VERSION, _unique_json, _container_owned,
                          fixture_command_env, run_checked)

# Only complete byte records count, even for preliminary checkpoints.
PREFIX = ('E2E-BASELINE-VERSION:', 'E2E-BASELINE-IP:', 'UPGRADE-BASELINE-P2P-PASS',
          'UPGRADE-BASELINE-READY', 'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS',
          'UPGRADE-STATE-PASS', 'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS',
          'P2P-OVERLAY-PASS', 'UPGRADE-REBOOT-PASS', 'E2E-CLIENT-VERSION:', 'UPGRADE-RELAY-PASS',
          'UPGRADE-CLIENT-PHASE-READY')
FINAL = ('UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
         'E2E-GUEST-VERSION:', 'VERSION-UPGRADE-PASS', 'RELAY-OVERLAY-PASS')
SIMPLE = ('P2P-OVERLAY-PASS', 'E2E-GUEST-VERSION:', 'RELAY-OVERLAY-PASS')
STAGES = frozenset(('preflight', 'compose_before', 'inspect_before', 'override_write',
                    'compose_after', 'config_invariant', 'recreate', 'verify_health',
                    'verify_health_no_container', 'verify_health_inspect_failed',
                    'verify_health_image_mismatch', 'verify_health_mounts_changed',
                    'verify_health_not_running', 'verify_health_unhealthy',
                    'verify_health_http_curl_failed', 'verify_health_api_invalid',
                    'verify_health_api_not_ready', 'verify_health_http_status',
                    'verify_health_network_invalid', 'verify_health_malformed_json'))


@lru_cache(maxsize=1)
def _guest_failures():
    # The guest diagnostic allowlist is data, never its unsafe substring printer.
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.FAILURES}

@lru_cache(maxsize=1)
def _server_stage_pair():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.paired_server_stage

@lru_cache(maxsize=1)
def _baseline_stages():
    # Share the fixed guest allowlist; do not infer a phase or guest cause.
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii'): entry.removeprefix('UPGRADE-STAGE: ')
            for entry in module.STAGES if entry.startswith('UPGRADE-STAGE: baseline-')}


@lru_cache(maxsize=1)
def _transport_diagnostics():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.TRANSPORT_DIAGNOSTICS}

@lru_cache(maxsize=1)
def _parser_categories():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.PARSER_CATEGORIES}


@lru_cache(maxsize=1)
def _outside_labels():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.OUTSIDE_LABELS}


@lru_cache(maxsize=1)
def _outside_sections():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.OUTSIDE_SECTIONS}

@lru_cache(maxsize=1)
def _ssh_rejections():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.SSH_REJECTIONS}

@lru_cache(maxsize=1)
def _ssh_line_classes():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.SSH_LINE_CLASSES}

@lru_cache(maxsize=1)
def _version_diagnostics():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.VERSION_DIAGNOSTICS}

@lru_cache(maxsize=1)
def _json_categories():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.JSON_CATEGORIES}


@lru_cache(maxsize=1)
def _control_subcategories():
    import importlib.util
    spec = importlib.util.spec_from_file_location('guest_failure', ROOT / 'guest-failure.py')
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {entry.encode('ascii') for entry in module.CONTROL_SUBCATEGORIES}

def _payload_fetch_classes():
    return {b'E2E-PAYLOAD-FETCH-CLASS: ' + value for value in (
        b'executable-missing', b'python-deadline', b'decode-or-other',
        b'runner-unavailable', b'wrapper-deadline-possible',
        b'wrapper-failure-possible', b'child-uninvokable-possible',
        b'child-missing-possible', b'fetch-generic-possible',
        b'fetch-connect-or-timeout-possible', b'fetch-http-response-possible',
        b'other-command-nonzero')}

def _prior_payload_marker(record):
    return record.startswith((b'E2E-PAYLOAD-DIAG:', b'E2E-PAYLOAD-FETCH-CLASS:'))


class SerialEvidence:
    def __init__(self, path: Path):
        self.path = path

    def records(self, *, strict=True) -> tuple[bytes, ...]:
        try:
            data = self.path.read_bytes()
        except FileNotFoundError:
            return ()
        except OSError:
            raise HostGateError('serial_invalid') from None
        if strict and data and not data.endswith(b'\n'):
            raise HostGateError('serial_invalid')
        return tuple(line.removesuffix(b'\r') for line in data.split(b'\n')[:-1])

    def proof(self) -> tuple[list[str], dict[str, str]]:
        ordered, values = [], {}
        names = set(PREFIX + FINAL + SIMPLE + ('CONFFILE-UPGRADE-PASS',))
        for record in self.records():
            if record in _guest_failures():
                raise HostGateError('guest_failure')
            # Never splitlines, decode with replacement, or normalize embedded CR.
            if any(byte < 32 or byte == 127 for byte in record):
                if record.startswith((b'E2E-', b'UPGRADE-', b'P2P-', b'RELAY-', b'CONFFILE-', b'VERSION-')):
                    raise HostGateError('serial_invalid')
                continue
            if not record.startswith((b'E2E-', b'UPGRADE-', b'P2P-', b'RELAY-', b'CONFFILE-', b'VERSION-')):
                continue
            try:
                line = record.decode('ascii')
            except UnicodeError:
                raise HostGateError('serial_invalid') from None
            if line in ('E2E-MOUNT-OK', 'RELAY-STOP-BEGIN', 'RELAY-STOP-DONE',
                        'RELAY-SERVICE-LAUNCHED'):
                continue
            if line.startswith('E2E-BASELINE-IP:'):
                if 'E2E-BASELINE-IP:' in values or not re.fullmatch(r'E2E-BASELINE-IP: 100(?:\.[0-9]{1,3}){3}', line):
                    raise HostGateError('serial_invalid')
                ip = line.split(': ', 1)[1]
                if any(int(part) > 255 for part in ip.split('.')):
                    raise HostGateError('serial_invalid')
                ordered.append('E2E-BASELINE-IP:')
                values['E2E-BASELINE-IP:'] = ip
                continue
            key = line.split(':', 1)[0] + ':' if line.startswith('E2E-') else line
            if key not in names or (key.endswith(':') and not re.fullmatch(
                    r'E2E-(?:BASELINE|CLIENT|GUEST)-VERSION: [0-9]+\.[0-9]+\.[0-9]+', line)):
                # Non-proof guest stage and fetch diagnostics are not verdicts.
                if line.startswith(('UPGRADE-STAGE:', 'E2E-FETCH-DIAG:')):
                    continue
                raise HostGateError('serial_invalid')
            ordered.append(key)
            if key.endswith(':'):
                values[key] = line.split(': ', 1)[1]
        return ordered, values

    def fixed_failure(self) -> bool:
        return self.fixed_failure_record() is not None

    def fixed_failure_record(self) -> str | None:
        """Return only a complete, exact, allowlisted guest FAIL record."""
        return next((record.decode('ascii') for record in self.records(strict=False)
                     if record in _guest_failures()), None)

    def server_proof_stage_record(self) -> str | None:
        try:
            raw = self.path.read_bytes().split(b'\n')[:-1]
        except OSError:
            return None
        records = [record.removesuffix(b'\r') for record in raw]
        first = next((index for index, record in enumerate(records)
                      if record.startswith(b'FAIL: ')), None)
        index = _server_stage_pair()(raw, records, first)
        return records[index].decode('ascii') if index is not None else None

    def baseline_payload_stage(self, records: tuple[bytes, ...]) -> str | None:
        """Last safe baseline observation before the first exact payload failure."""
        first = next((index for index, record in enumerate(records)
                      if record.startswith(b'FAIL: ')), None)
        if first is None or records[first] != b'FAIL: payload-invalid':
            return None
        stages = _baseline_stages()
        observed = None
        seen = set()
        for record in records[:first]:
            if record == b'UPGRADE-BASELINE-READY':
                return 'none-observed'  # The baseline wait has ended; earlier stages are stale.
            if record.startswith(b'UPGRADE-STAGE:'):
                if record not in stages or record in seen:
                    return 'none-observed'
                seen.add(record)
                observed = stages[record]
        return observed or 'none-observed'

    def version_diagnostic_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only a closed diagnostic immediately before the first exact version FAIL."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: status-versions-invalid' and index > 0
                        and records[index - 1] in _version_diagnostics()
                        and not any(previous in _version_diagnostics()
                                    for previous in records[:index - 1])):
                    return records[index - 1].decode('ascii')
                break
        return None

    def payload_diagnostic_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only a unique, complete diagnostic adjacent to the first payload FAIL."""
        records = self.records(strict=False) if records is None else records
        fetch_classes = _payload_fetch_classes()
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: payload-invalid' and index > 0
                        and records[index - 1] == b'E2E-PAYLOAD-DIAG: nonce-mismatch'
                        and not any(_prior_payload_marker(previous)
                                    for previous in records[:index - 1])):
                    return records[index - 1].decode('ascii')
                if (record == b'FAIL: payload-invalid' and index >= 2
                        and records[index - 2] == b'E2E-PAYLOAD-DIAG: fetch-unavailable'
                        and records[index - 1] in fetch_classes
                        and not any(_prior_payload_marker(previous)
                                    for previous in records[:index - 2])):
                    return records[index - 2].decode('ascii')
                break
        return None

    def payload_fetch_class_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: payload-invalid' and index >= 2
                        and records[index - 2] == b'E2E-PAYLOAD-DIAG: fetch-unavailable'
                        and records[index - 1] in _payload_fetch_classes()
                        and not any(_prior_payload_marker(previous)
                                    for previous in records[:index - 2])):
                    return records[index - 1].decode('ascii')
                break
        return None

    def json_category_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Closed location only in the first exact adjacent schema-failure chain."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: status-versions-invalid' and index >= 2
                        and records[index - 1] == b'E2E-VERSION-DIAG: schema-rejected'
                        and records[index - 2] in _json_categories()
                        and not any(previous in _json_categories() or previous in _version_diagnostics()
                                    for previous in records[:index - 2])):
                    if (records[index - 2] == b'E2E-JSON-CATEGORY: control-field-or-state'
                            and self.control_subcategory_record(records) is None):
                        return None
                    return records[index - 2].decode('ascii')
                break
        return None

    def control_subcategory_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only source-owned subtype in the first adjacent control rejection chain."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: status-versions-invalid' and index >= 3
                        and records[index - 1] == b'E2E-VERSION-DIAG: schema-rejected'
                        and records[index - 2] == b'E2E-JSON-CATEGORY: control-field-or-state'
                        and records[index - 3] in _control_subcategories()
                        and not any(previous.startswith(b'E2E-CONTROL-SUBCATEGORY:') or
                                    previous in _json_categories() or previous in _version_diagnostics()
                                    for previous in records[:index - 3])):
                    return records[index - 3].decode('ascii')
                break
        return None

    def transport_diagnostic_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Pair an exact diagnostic with the first terminal transport FAIL."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if (record == b'FAIL: status-transport-invalid' and index > 0
                        and records[index - 1] in _transport_diagnostics()):
                    return records[index - 1].decode('ascii')
                if (record == b'FAIL: status-transport-invalid' and index > 1
                        and self.parser_category_record(records) is not None):
                    offset = (5 if self.ssh_line_class_record(records) is not None else
                              4 if self.ssh_rejection_record(records) is not None else
                              3 if (self.outside_label_record(records) is not None or
                                    self.outside_section_record(records) is not None) else 2)
                    return records[index - offset].decode('ascii')
                break
        return None

    def parser_category_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only a phase-matched category adjacent to the first terminal FAIL."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if record == b'FAIL: status-transport-invalid' and index > 1:
                    offset = (5 if self.ssh_line_class_record(records) is not None else
                              4 if self.ssh_rejection_record(records) is not None else
                              3 if (self.outside_label_record(records) is not None or
                                    self.outside_section_record(records) is not None) else 2)
                    diag, category = records[index - offset:index - offset + 2]
                    if (diag in (b'E2E-TRANSPORT-DIAG: pre-parser-rejected',
                                 b'E2E-TRANSPORT-DIAG: post-parser-rejected')
                            and category in _parser_categories()
                            and category.startswith(b'E2E-PARSER-CATEGORY: ' + diag.split(b': ', 1)[1].split(b'-', 1)[0] + b'-')):
                        return category.decode('ascii')
                break
        return None

    def outside_label_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Accept only the closed label directly after matching outside-field category."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if record == b'FAIL: status-transport-invalid' and index > 2:
                    diag, category, label = records[index - 3:index]
                    if diag in (b'E2E-TRANSPORT-DIAG: pre-parser-rejected',
                                b'E2E-TRANSPORT-DIAG: post-parser-rejected') and label in _outside_labels():
                        phase = diag.split(b': ', 1)[1].split(b'-', 1)[0]
                        if (category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-field'
                                and label.startswith(b'E2E-OUTSIDE-LABEL: ' + phase + b'-')):
                            return label.decode('ascii')
                break
        return None

    def outside_section_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only a closed source boundary paired with the first parser failure."""
        records = self.records(strict=False) if records is None else records
        if self.ssh_line_class_record(records) is not None:
            for index, record in enumerate(records):
                if record.startswith(b'FAIL: '):
                    return records[index - 3].decode('ascii')
        if self.ssh_rejection_record(records) is not None:
            for index, record in enumerate(records):
                if record.startswith(b'FAIL: '):
                    return records[index - 2].decode('ascii')
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if record == b'FAIL: status-transport-invalid' and index > 2:
                    diag, category, section = records[index - 3:index]
                    if diag in (b'E2E-TRANSPORT-DIAG: pre-parser-rejected',
                                b'E2E-TRANSPORT-DIAG: post-parser-rejected') and section in _outside_sections():
                        phase = diag.split(b': ', 1)[1].split(b'-', 1)[0]
                        if (category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                                and section.startswith(b'E2E-OUTSIDE-SECTION: ' + phase + b'-')):
                            return section.decode('ascii')
                break
        return None

    def ssh_rejection_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Only a closed SSH shape after matching section and before terminal FAIL."""
        records = self.records(strict=False) if records is None else records
        if self.ssh_line_class_record(records) is not None:
            for index, record in enumerate(records):
                if record.startswith(b'FAIL: '):
                    return records[index - 2].decode('ascii')
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if record == b'FAIL: status-transport-invalid' and index > 3:
                    diag, category, section, shape = records[index - 4:index]
                    for phase in (b'pre', b'post'):
                        if (diag == b'E2E-TRANSPORT-DIAG: ' + phase + b'-parser-rejected'
                                and category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                                and section == b'E2E-OUTSIDE-SECTION: ' + phase + b'-ssh'
                                and shape in _ssh_rejections()
                                and shape.startswith(b'E2E-SSH-REJECTION: ' + phase + b'-')):
                            return shape.decode('ascii')
                break
        return None

    def ssh_line_class_record(self, records: tuple[bytes, ...] | None = None) -> str | None:
        """Require a closed class after unknown SSH transition at the first FAIL."""
        records = self.records(strict=False) if records is None else records
        for index, record in enumerate(records):
            if record.startswith(b'FAIL: '):
                if record == b'FAIL: status-transport-invalid' and index > 4:
                    diag, category, section, shape, line_class = records[index - 5:index]
                    for phase in (b'pre', b'post'):
                        if (diag == b'E2E-TRANSPORT-DIAG: ' + phase + b'-parser-rejected'
                                and category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                                and section == b'E2E-OUTSIDE-SECTION: ' + phase + b'-ssh'
                                and shape == b'E2E-SSH-REJECTION: ' + phase + b'-ssh-transition-unknown'
                                and line_class in _ssh_line_classes()
                                and line_class.startswith(b'E2E-SSH-LINE-CLASS: ' + phase + b'-')):
                            return line_class.decode('ascii')
                break
        return None

    def any_failure(self) -> bool:
        return any(record.startswith(b'FAIL: ') for record in self.records(strict=False))


def _await(evidence, marker, reason, *, collector=None, attempts=240, pause=time.sleep):
    token = marker.encode('ascii')
    for _ in range(attempts):
        records = evidence.records(strict=False)
        status = collector() if collector is not None else None
        if any(record.startswith(b'FAIL: ') for record in records):
            fixed = next((record.decode('ascii') for record in records
                          if record in _guest_failures()), None)
            if fixed is not None:
                version_diagnostic = evidence.version_diagnostic_record(records)
                if version_diagnostic is not None and fixed == 'FAIL: status-versions-invalid':
                    control_subcategory = evidence.control_subcategory_record(records)
                    if control_subcategory is not None:
                        print(control_subcategory, file=sys.stderr)
                    json_category = evidence.json_category_record(records)
                    if json_category is not None:
                        print(json_category, file=sys.stderr)
                    print(version_diagnostic, file=sys.stderr)
                diagnostic = evidence.transport_diagnostic_record(records)
                if reason == 'final' and fixed == 'FAIL: status-transport-invalid':
                    server_stage = evidence.server_proof_stage_record()
                    if server_stage is not None:
                        print(server_stage, file=sys.stderr)
                if diagnostic is not None:
                    print(diagnostic, file=sys.stderr)
                category = evidence.parser_category_record(records)
                if category is not None and fixed == 'FAIL: status-transport-invalid':
                    print(category, file=sys.stderr)
                outside_label = evidence.outside_label_record(records)
                if outside_label is not None and fixed == 'FAIL: status-transport-invalid':
                    print(outside_label, file=sys.stderr)
                outside_section = evidence.outside_section_record(records)
                if outside_section is not None and fixed == 'FAIL: status-transport-invalid':
                    print(outside_section, file=sys.stderr)
                ssh_rejection = evidence.ssh_rejection_record(records)
                if ssh_rejection is not None and fixed == 'FAIL: status-transport-invalid':
                    print(ssh_rejection, file=sys.stderr)
                ssh_line_class = evidence.ssh_line_class_record(records)
                if ssh_line_class is not None and fixed == 'FAIL: status-transport-invalid':
                    print(ssh_line_class, file=sys.stderr)
                if fixed == 'FAIL: payload-invalid':
                    payload_diagnostic = evidence.payload_diagnostic_record(records)
                    if payload_diagnostic is not None:
                        print(payload_diagnostic, file=sys.stderr)
                        fetch_class = evidence.payload_fetch_class_record(records)
                        if fetch_class is not None:
                            print(fetch_class, file=sys.stderr)
                    if reason == 'baseline':
                        stage = evidence.baseline_payload_stage(records)
                        if stage is not None:
                            print('E2E-PAYLOAD-LAST-STAGE: ' + stage, file=sys.stderr)
                print(fixed, file=sys.stderr)
                raise HostGateError(reason + '_guest_failure')
            raise HostGateError(reason + ('_collector_exit' if status is not None else '_phase_invalid'))
        if status is not None and (reason != 'final' or status != 0 or token not in records):
            raise HostGateError(reason + '_collector_exit')
        if token in records:
            return
        pause(2)
    raise HostGateError(reason + '_phase_timeout')


def _prefix(evidence, expected, versions, reason):
    try:
        observed, values = evidence.proof()
        valid = observed == list(expected) and all(values.get(key) == value for key, value in versions.items())
        if not valid:
            raise HostGateError(reason)
        return values
    except HostGateError as error:
        if error.reason == 'guest_failure':
            raise HostGateError(reason) from None
        raise


def await_baseline(evidence, baseline, *, collector=None, attempts=240, pause=time.sleep):
    _await(evidence, 'UPGRADE-BASELINE-READY', 'baseline', collector=collector, attempts=attempts, pause=pause)
    values = _prefix(evidence, PREFIX[:4], {'E2E-BASELINE-VERSION:': baseline}, 'baseline_phase_invalid')
    if 'E2E-BASELINE-IP:' not in values:
        raise HostGateError('baseline_phase_invalid')
    return values['E2E-BASELINE-IP:']


def await_client_prefix(evidence, baseline, candidate, *, collector=None, attempts=240, pause=time.sleep):
    _await(evidence, 'UPGRADE-CLIENT-PHASE-READY', 'client', collector=collector, attempts=attempts, pause=pause)
    values = _prefix(evidence, PREFIX, {'E2E-BASELINE-VERSION:': baseline,
                         'E2E-CLIENT-VERSION:': candidate}, 'client_phase_invalid')
    if 'E2E-BASELINE-IP:' not in values:
        raise HostGateError('client_phase_invalid')
    return values['E2E-BASELINE-IP:']


def await_final(evidence, baseline, candidate, *, collector=None, attempts=240, pause=time.sleep):
    _await(evidence, 'RELAY-OVERLAY-PASS', 'final', collector=collector, attempts=attempts, pause=pause)
    values = _prefix(evidence, PREFIX + FINAL, {'E2E-BASELINE-VERSION:': baseline,
                         'E2E-CLIENT-VERSION:': candidate,
                         'E2E-GUEST-VERSION:': candidate}, 'final_phase_invalid')
    return values['E2E-GUEST-VERSION:']


def _peer_status(config, fixture, reason):
    try:
        peer = _container_owned(config, config.peer, fixture.peer_token)
        if not peer:
            raise HostGateError(reason)
        text = run_checked(['docker', 'exec', peer, 'netbird', 'status'],
                           env=fixture_command_env(config), timeout=15)
        versions = re.findall(r'(?m)^\s*Daemon version: ([0-9]+\.[0-9]+\.[0-9]+)\s*$', text)
        ips = re.findall(r'(?m)^\s*NetBird IP: (100(?:\.[0-9]{1,3}){3})(?:/[0-9]+)?\s*$', text)
        if (len(versions) != 1 or versions[0] != config.fixture_version or
                len(ips) != 1 or ips[0] != fixture.peer_ip or
                text.count('Management: Connected') != 1 or text.count('Signal: Connected') != 1):
            raise HostGateError(reason)
        return versions[0]
    except HostGateError:
        raise HostGateError(reason) from None


def _identity(config, fixture, ip, filename, mode, reason):
    try:
        # Script reads PAT privately; stdout and stderr suppressed. URL/IP and
        # mode are validated beforehand and no subprocess exception is chained.
        if not re.fullmatch(r'100(?:\.[0-9]{1,3}){3}', ip):
            raise HostGateError(reason)
        run_checked(['python3', str(ROOT / 'peer-identity.py'), 'http://' + fixture.server_ip,
                     str(config.fixture_work / 'state/pat'), ip, str(config.state / filename), mode],
                    env=fixture_command_env(config), timeout=30, capture_private=False)
    except HostGateError:
        raise HostGateError(reason) from None


def _stage(path):
    try:
        if path.is_symlink() or path.stat().st_size > 32:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    return data[:-1].decode('ascii') if data.endswith(b'\n') and data[:-1].decode('ascii', 'replace') in STAGES else None


def _server_image(config, expected, *, upgraded):
    """Measure the Compose-selected, owned container, not a configured tag."""
    failure = False
    value = None
    try:
        work = config.fixture_work
        args = ['docker', 'compose', '-f', str(work / 'docker-compose.yml'),
                '-f', str(work / 'compose.ci.yml')]
        if upgraded:
            args += ['-f', str(work / 'compose.upgrade.yml')]
        container_id = run_checked(args + ['ps', '-q', 'netbird-server'],
                                   env=fixture_command_env(config), timeout=15).strip()
        if not HEX64.fullmatch(container_id) or not VERSION.fullmatch(expected):
            raise ValueError('invalid server identity')
        inspected = json.loads(run_checked(['docker', 'inspect', '-f', '{{json .}}', container_id],
                                           env=fixture_command_env(config), timeout=15), object_pairs_hook=_unique_json)
        image = inspected['Config']['Image']
        labels = inspected['Config']['Labels']
        if (inspected['Id'] != container_id or inspected['State']['Running'] is not True or
                labels['com.docker.compose.project'] != work.name or
                labels['com.docker.compose.service'] != 'netbird-server' or
                image != 'netbirdio/netbird-server:' + expected):
            raise ValueError('wrong owned server image')
        value = (image.rsplit(':', 1)[1], container_id)
    except (HostGateError, OSError, ValueError, TypeError, KeyError, RecursionError, AttributeError):
        failure = True
    if failure:
        raise HostGateError('server_image_invalid')
    return value


@dataclass(frozen=True)
class MigrationEvidence:
    reference_before: str
    reference_after: str
    server_before: str
    server_after: str
    server_id: str


def migrate_server(config, fixture, evidence, guest_ip, *, collector=None, pause=time.sleep):
    """Check full measured client prefix, then migrate the *owned* fixture once."""
    if await_client_prefix(evidence, config.fixture_version, config.candidate_version,
                           collector=collector, pause=pause) != guest_ip:
        raise HostGateError('guest_identity_changed')
    server_before, old_id = _server_image(config, config.fixture_version, upgraded=False)
    before = _peer_status(config, fixture, 'reference_before_invalid')
    _identity(config, fixture, fixture.peer_ip, 'reference-peer-id', 'baseline', 'reference_before_invalid')
    _identity(config, fixture, guest_ip, 'baseline-peer-id', 'compare', 'guest_identity_changed')
    stage_file = config.state / 'server-transition-stage'
    try:
        stage_file.unlink(missing_ok=True)
    except OSError:
        raise HostGateError('server_transition_failed', 'preflight') from None
    await_client_prefix(evidence, config.fixture_version, config.candidate_version,
                        collector=collector, attempts=1, pause=pause)
    try:
        helper_result = run_checked([str(ROOT / 'fixtures/upstream/upgrade-server.sh'), str(config.fixture_work),
                                     config.fixture_version, config.candidate_version, str(stage_file)],
                                    env=fixture_command_env(config), timeout=300)
    except HostGateError:
        raise HostGateError('server_transition_failed', _stage(stage_file)) from None
    helper_match = re.fullmatch(
        r'Server migration verified \(image, management API, mounts\)\nSERVER-CONTAINER-ID: ([a-f0-9]{64})\n',
        helper_result)
    if helper_match is None:
        raise HostGateError('server_image_invalid')
    server_after, new_id = _server_image(config, config.candidate_version, upgraded=True)
    if new_id == old_id or new_id != helper_match[1]:
        raise HostGateError('server_image_invalid')
    status_failed = False
    after = ''
    try:
        after = _peer_status(config, fixture, 'reference_after_changed')
    except HostGateError:
        status_failed = True
    if status_failed:
        raise HostGateError('reference_after_changed', 'status-check')
    identity_failed = False
    try:
        _identity(config, fixture, fixture.peer_ip, 'reference-peer-id', 'compare', 'reference_after_changed')
    except HostGateError:
        identity_failed = True
    if identity_failed:
        raise HostGateError('reference_after_changed', 'identity-compare')
    _identity(config, fixture, guest_ip, 'baseline-peer-id', 'compare', 'guest_identity_changed')
    try:
        (config.state / 'config/continue-server-upgrade').touch(exist_ok=False)
    except OSError:
        raise HostGateError('resume_signal_failed') from None
    return MigrationEvidence(before, after, server_before, server_after, new_id)


def _simple_final(evidence, candidate, mode, *, collector, pause=time.sleep):
    _await(evidence, 'RELAY-OVERLAY-PASS', 'final', collector=collector, pause=pause)
    expected = (('CONFFILE-UPGRADE-PASS',) if mode == RunMode.CONFFILE else ()) + SIMPLE
    values = _prefix(evidence, expected, {'E2E-GUEST-VERSION:': candidate}, 'final_phase_invalid')
    return values['E2E-GUEST-VERSION:']


def _result_path(config):
    return Path(os.environ.get('E2E_RESULT_DIR') or config.state.parent) / 'e2e-result.json'


def _write_result(config, payload):
    path = _result_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, separators=(',', ':')) + '\n')


def _verify_cleanup(config):
    fixture_suffix = '-' + config.arch.replace('_', '-')
    work_name = config.fixture_work.name
    if not work_name.startswith('nbfixture-') or not work_name.endswith(fixture_suffix):
        raise HostGateError('cleanup_failed')
    github_id = work_name[len('nbfixture-'):-len(fixture_suffix)]
    try:
        run_checked([str(ROOT / 'verify-cleanup.sh'), config.arch],
                    env=fixture_command_env(config, RUNNER_TEMP=str(config.state.parent),
                                            GITHUB_RUN_ID=github_id),
                    timeout=60, capture_private=False)
    except HostGateError:
        raise HostGateError('cleanup_failed') from None


def _execute(config, scenario):
    failure = None
    payload = None
    try:
        payload = scenario(config)
    except Exception as error:
        reason = error.reason if isinstance(error, HostGateError) else 'server_transition_failed'
        stage = error.stage if isinstance(error, HostGateError) else None
        if reason not in ('client_phase_timeout', 'client_guest_failure', 'client_collector_exit',
                          'client_phase_invalid', 'reference_before_invalid', 'guest_identity_changed',
                          'server_transition_failed', 'server_image_invalid', 'reference_after_changed', 'reference_final_changed',
                          'resume_signal_failed', 'cleanup_failed', 'baseline_phase_timeout',
                          'baseline_guest_failure', 'baseline_collector_exit',
                          'baseline_phase_invalid', 'final_phase_invalid', 'final_phase_timeout',
                          'final_guest_failure', 'final_collector_exit', 'serial_invalid'):
            reason = 'server_transition_failed'
        if not ((reason == 'reference_after_changed' and isinstance(stage, str) and
                 stage in ('status-check', 'identity-compare')) or
                (reason == 'server_transition_failed' and isinstance(stage, str) and stage in STAGES)):
            stage = None
        failure = HostGateError(reason, stage)
    # Always read resources back after the ownership contexts leave, even on
    # failure. Run outside the exception handler to discard private contexts.
    try:
        _verify_cleanup(config)
    except Exception:
        failure = HostGateError('cleanup_failed')
    if failure is not None:
        result = {'version_upgrade': config.mode == RunMode.VERSION,
                  'server_migration': False, 'server_migration_reason': failure.reason}
        if failure.stage is not None:
            result['server_migration_stage'] = failure.stage
        _write_result(config, result)
        raise failure
    _write_result(config, payload)


def _start_guest(config, fixture):
    key = (config.fixture_work / 'state/setup-key').read_text().strip()
    return GuestVM(config, setup_key=key, management_url='http://' + fixture.server_ip,
                   peer_ip=fixture.peer_ip)


def _upgrade(config):
    with Fixture(config) as fixture:
        with _start_guest(config, fixture) as vm:
            vm.start_serial_collector()
            evidence = SerialEvidence(config.state / 'console.log')
            collector = lambda: vm.serial_collector.poll()
            guest_ip = await_baseline(evidence, config.fixture_version, collector=collector)
            _peer_status(config, fixture, 'reference_before_invalid')
            _identity(config, fixture, guest_ip, 'baseline-peer-id', 'baseline', 'guest_identity_changed')
            (config.state / 'config/setup-key').unlink()
            (config.state / 'config/continue-upgrade').touch(exist_ok=False)
            migration = migrate_server(config, fixture, evidence, guest_ip,
                                       collector=collector)
            client_measured = evidence.proof()[1]['E2E-CLIENT-VERSION:']
            guest_final = await_final(evidence, config.fixture_version, config.candidate_version,
                                      collector=collector)
            baseline_measured = evidence.proof()[1]['E2E-BASELINE-VERSION:']
            reference_final = _peer_status(config, fixture, 'reference_final_changed')
            _identity(config, fixture, fixture.peer_ip, 'reference-peer-id', 'compare', 'reference_final_changed')
            _identity(config, fixture, guest_ip, 'baseline-peer-id', 'compare', 'guest_identity_changed')
            server_final, final_id = _server_image(config, config.candidate_version, upgraded=True)
            if (reference_final != migration.reference_after or final_id != migration.server_id or
                    server_final != migration.server_after):
                raise HostGateError('reference_final_changed')
    return dict(p2p_connection=True, p2p_payload=True, relay_connection=True, relay_payload=True,
                guest_version=guest_final, reference_version=reference_final, version_upgrade=True,
                baseline_p2p_connection=True, baseline_p2p_payload=True, baseline_phase=True,
                client_phase=True, server_phase=True, baseline_enrolled=True, in_place_apk=True,
                state_preserved=True, identity_preserved=True, ip_preserved=True,
                keyless_reconnect=True, reboot_reconnect=True, upgrade_p2p_payload=True,
                upgrade_relay_payload=True, server_migration=True, server_p2p_payload=True,
                server_relay_payload=True, server_before_version=migration.server_before,
                server_after_version=server_final, reference_before_version=migration.reference_before,
                reference_after_version=migration.reference_after, reference_ip_preserved=True,
                reference_identity_preserved=True, guest_identity_preserved=True,
                baseline_version=baseline_measured, candidate_guest_version=client_measured)


def _simple(config):
    with Fixture(config) as fixture:
        with _start_guest(config, fixture) as vm:
            vm.start_serial_collector()
            evidence = SerialEvidence(config.state / 'console.log')
            measured = _simple_final(evidence, config.candidate_version, config.mode,
                                      collector=lambda: vm.serial_collector.poll())
            reference = _peer_status(config, fixture, 'reference_final_changed')
    return dict(p2p_connection=True, p2p_payload=True, relay_connection=True,
                relay_payload=True, guest_version=measured, reference_version=reference)


def run_version_upgrade(config: RunConfig) -> None:
    if config.mode != RunMode.VERSION:
        raise HostGateError('mode_invalid')
    return _execute(config, _upgrade)


def run_fresh(config: RunConfig) -> None:
    if config.mode != RunMode.FRESH:
        raise HostGateError('mode_invalid')
    return _execute(config, _simple)


def run_conffile_upgrade(config: RunConfig) -> None:
    if config.mode != RunMode.CONFFILE:
        raise HostGateError('mode_invalid')
    return _execute(config, _simple)
