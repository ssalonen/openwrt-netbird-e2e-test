#!/usr/bin/env python3
"""Print only fixed, non-secret guest upgrade failure/stage markers."""
import re
import sys
from pathlib import Path

STAGES = {
    'UPGRADE-STAGE: baseline-package',
    'UPGRADE-STAGE: baseline-service',
    'UPGRADE-STAGE: baseline-enrollment',
    'UPGRADE-STAGE: baseline-state',
    'UPGRADE-STAGE: baseline-p2p',
    'UPGRADE-STAGE: server-p2p-proof',
    'UPGRADE-STAGE: server-relay-proof',
    'UPGRADE-BASELINE-P2P-PASS',
    'UPGRADE-BASELINE-READY',
    'UPGRADE-IP-PASS',
    'UPGRADE-STATE-PASS',
    'UPGRADE-P2P-PASS',
    'UPGRADE-REBOOT-PASS',
    'UPGRADE-RELAY-PASS',
    'UPGRADE-CLIENT-PHASE-READY',
    'UPGRADE-SERVER-P2P-PASS',
    'UPGRADE-SERVER-RELAY-PASS',
    'UPGRADE-IN-PLACE-PASS',
    'UPGRADE-KEYLESS-PASS',
}
FAILURES = {
    # Python guest and boot shim emit only these fixed, non-sensitive reasons.
    'FAIL: package-invalid',
    'FAIL: state-invalid',
    'FAIL: status-versions-invalid',
    'FAIL: status-transport-invalid',
    'FAIL: payload-invalid',
    'FAIL: guest-operation-invalid',
    'FAIL: guest-python-import-invalid',
    'FAIL: guest could not mount NetBird E2E config share',
}
TRANSPORT_DIAGNOSTICS = {
    'E2E-TRANSPORT-DIAG: ' + reason for reason in (
        'pre-initial-idle', 'pre-target-idle', 'pre-target-mismatch',
        'pre-target-missing', 'pre-parser-rejected', 'pre-status-read-failed',
        'pre-retry-sleep-failed',
        'post-target-idle', 'post-target-mismatch', 'post-target-missing',
        'post-parser-rejected', 'post-status-read-failed',
    )
}
VERSION_DIAGNOSTICS = {'E2E-VERSION-DIAG: ' + reason for reason in
                       ('read-failed', 'schema-rejected', 'version-mismatch', 'link-not-connected',
                        'daemon-connecting')}
JSON_CATEGORIES = {'E2E-JSON-CATEGORY: ' + category for category in (
    'envelope-or-bounds', 'version-field', 'root-ip',
    'control-field-or-state', 'peer-field-or-state')}
CONTROL_SUBCATEGORIES = {'E2E-CONTROL-SUBCATEGORY: ' + subtype for subtype in (
    'daemon-state-idle', 'daemon-state-connecting', 'daemon-state-needs-login',
    'daemon-state-login-failed', 'daemon-state-session-expired', 'daemon-state-unknown',
    'daemon-state-shape', 'link-not-connected', 'link-shape')}
PAYLOAD_DIAGNOSTICS = {'E2E-PAYLOAD-DIAG: fetch-unavailable',
                       'E2E-PAYLOAD-DIAG: nonce-mismatch'}
PAYLOAD_FETCH_CLASSES = {'E2E-PAYLOAD-FETCH-CLASS: ' + kind for kind in (
    'executable-missing', 'python-deadline', 'decode-or-other',
    'runner-unavailable', 'wrapper-deadline-possible',
    'wrapper-failure-possible', 'child-uninvokable-possible',
    'child-missing-possible', 'fetch-generic-possible',
    'fetch-connect-or-timeout-possible', 'fetch-http-response-possible',
    'other-command-nonzero')}


def lf_records(path):
    # Ignore unterminated tails; strip at most one CR only when matching a record.
    return Path(path).read_bytes().split(b'\n')[:-1]


def first_terminal(records):
    return next((index for index, record in enumerate(records) if b'FAIL: ' in record), None)


def has_fixed_failure(path):
    # A later allowlisted code never overrides the first complete terminal record.
    try:
        records = lf_records(path)
    except OSError:
        return False
    first = first_terminal(records)
    fixed = {marker.encode('ascii') for marker in FAILURES}
    return first is not None and records[first].removesuffix(b'\r') in fixed


def paired_server_stage(raw_records, records, failure):
    """Only a uniquely positioned, complete stage for the first mismatch."""
    if (failure is None or failure < 2 or
            records[failure] != b'FAIL: status-transport-invalid' or
            records[failure - 1] != b'E2E-TRANSPORT-DIAG: pre-target-mismatch'):
        return None
    stage_index = failure - 2
    stage = records[stage_index]
    p2p = b'UPGRADE-STAGE: server-p2p-proof'
    relay = b'UPGRADE-STAGE: server-relay-proof'
    passed = b'UPGRADE-SERVER-P2P-PASS'
    if stage not in (p2p, relay):
        return None
    # Inspect original complete records, not filtered or CR-normalized output.
    earlier = raw_records[:failure]
    if any(b'E2E-TRANSPORT-DIAG:' in raw or b'FAIL: ' in raw
           for raw in earlier[:stage_index]):
        return None
    for marker in (p2p, relay):
        occurrences = [index for index, raw in enumerate(earlier) if marker in raw]
        if any(records[index] != marker for index in occurrences) or len(occurrences) > 1:
            return None
    passes = [index for index, raw in enumerate(earlier) if passed in raw]
    if stage == p2p:
        if passes or any(relay in raw for raw in earlier):
            return None
    elif (stage_index == 0 or passes != [stage_index - 1] or
          records[stage_index - 1] != passed):
        return None
    return stage_index


def main(path):
    markers = STAGES | FAILURES | TRANSPORT_DIAGNOSTICS
    fixed = {entry.encode('ascii') for entry in markers}
    safe = []
    raw_records = lf_records(path)
    records = [raw.removesuffix(b'\r') for raw in raw_records]
    first_failure = first_terminal(raw_records)
    paired_stage = paired_server_stage(raw_records, records, first_failure)
    paired_version = (first_failure - 1 if first_failure is not None and first_failure > 0
                      and records[first_failure] == b'FAIL: status-versions-invalid'
                      and not any(record in {entry.encode('ascii') for entry in VERSION_DIAGNOSTICS}
                                  for record in records[:first_failure - 1])
                      and records[first_failure - 1] in
                      {entry.encode('ascii') for entry in VERSION_DIAGNOSTICS} else None)
    paired_json = (first_failure - 2 if paired_version is not None and first_failure is not None
                   and first_failure >= 2
                   and records[paired_version] == b'E2E-VERSION-DIAG: schema-rejected'
                   and records[first_failure - 2] in {entry.encode('ascii') for entry in JSON_CATEGORIES}
                   and not any(record in {entry.encode('ascii') for entry in JSON_CATEGORIES | VERSION_DIAGNOSTICS}
                               for record in records[:first_failure - 2]) else None)
    subtypes = {entry.encode('ascii') for entry in CONTROL_SUBCATEGORIES}
    paired_control = (first_failure - 3 if paired_json is not None and first_failure is not None
                      and first_failure >= 3
                      and records[paired_json] == b'E2E-JSON-CATEGORY: control-field-or-state'
                      and records[first_failure - 3] in subtypes
                      and not any(record.startswith(b'E2E-CONTROL-SUBCATEGORY:')
                                  for record in records[:first_failure - 3])
                      else None)
    if paired_json is not None and records[paired_json] == b'E2E-JSON-CATEGORY: control-field-or-state' and paired_control is None:
        paired_json = None
    fetch_classes = {entry.encode('ascii') for entry in PAYLOAD_FETCH_CLASSES}
    paired_payload = (first_failure - 1 if first_failure is not None and first_failure > 0
                      and records[first_failure] == b'FAIL: payload-invalid'
                      and records[first_failure - 1] == b'E2E-PAYLOAD-DIAG: nonce-mismatch'
                      and not any(record.startswith((b'E2E-PAYLOAD-DIAG:',
                                                     b'E2E-PAYLOAD-FETCH-CLASS:'))
                                  for record in records[:first_failure - 1])
                      else None)
    paired_fetch_class = (first_failure - 1 if first_failure is not None and first_failure >= 2
                          and records[first_failure] == b'FAIL: payload-invalid'
                          and records[first_failure - 2] == b'E2E-PAYLOAD-DIAG: fetch-unavailable'
                          and records[first_failure - 1] in fetch_classes
                          and not any(record.startswith((b'E2E-PAYLOAD-DIAG:',
                                                         b'E2E-PAYLOAD-FETCH-CLASS:'))
                                      for record in records[:first_failure - 2]) else None)
    payload_chain_start = None
    version_chain_start = None
    stage_chain_start = None
    unknown_start = None
    version_chain_length = (4 if paired_control is not None else
                            3 if paired_json is not None else 2)
    # A rejected parent immediately before the diagnostic is not an independent
    # two-record chain; do not reserve an orphan after pairing rejects its parent.
    version_parent = (records[paired_version - 1] if paired_version is not None
                      and paired_version > 0 else b'')
    version_source_start = (paired_control if paired_control is not None else
                            paired_json if paired_json is not None else paired_version)
    reserve_version = (paired_version is not None and
                       (paired_json is not None or not version_parent.startswith(
                           (b'E2E-JSON-CATEGORY:', b'E2E-CONTROL-SUBCATEGORY:'))) and
                       not any(record.startswith((b'E2E-CONTROL-SUBCATEGORY:',
                                                  b'E2E-JSON-CATEGORY:', b'E2E-VERSION-DIAG:'))
                               for record in records[:version_source_start]))
    unknown_failure = (first_failure is not None and
                       records[first_failure] not in {entry.encode('ascii') for entry in FAILURES})
    transport_fixed = {entry.encode('ascii') for entry in TRANSPORT_DIAGNOSTICS}
    for index, record in enumerate(records):
        if unknown_failure and index == first_failure:
            unknown_start = len(safe)
            safe.append('guest failure with unrecognized terminal marker')
            continue
        if (first_failure is not None and index > first_failure and b'FAIL: ' in raw_records[index]
                or unknown_failure and (record in transport_fixed or record.endswith(b'-PASS'))):
            continue
        if index == paired_stage:
            stage_chain_start = len(safe)
            safe.append(record.decode('ascii'))
            continue
        if reserve_version and index == version_source_start:
            version_chain_start = len(safe)
        if paired_fetch_class is not None and index == paired_fetch_class - 1:
            payload_chain_start = len(safe)
            safe.append(record.decode('ascii'))
            continue
        if index == paired_fetch_class:
            safe.append(record.decode('ascii'))
            continue
        if index == paired_payload:
            payload_chain_start = len(safe)
            safe.append(record.decode('ascii'))
            continue
        if index == paired_control:
            safe.append(record.decode('ascii'))
            continue
        if index == paired_json:
            safe.append(record.decode('ascii'))
            continue
        if index == paired_version:
            safe.append(record.decode('ascii'))
            continue
        if record in fixed and record not in (b'UPGRADE-STAGE: server-p2p-proof',
                                               b'UPGRADE-STAGE: server-relay-proof'):
            safe.append(record.decode('ascii'))
    excerpt = safe[-8:]
    chain_start = (stage_chain_start if stage_chain_start is not None else
                   payload_chain_start if payload_chain_start is not None else
                   version_chain_start if version_chain_start is not None else unknown_start)
    if chain_start is not None:
        # Retain the validated first terminal chain intact, then take the newest
        # independent allowlisted records without changing their original order.
        length = (3 if stage_chain_start is not None else
                  (3 if paired_fetch_class is not None else 2)
                  if payload_chain_start is not None else
                  version_chain_length if version_chain_start is not None else 1)
        selected = set(range(chain_start, chain_start + length))
        for index in range(len(safe) - 1, -1, -1):
            if len(selected) == 8:
                break
            selected.add(index)
        excerpt = [line for index, line in enumerate(safe) if index in selected]
    for line in excerpt:
        print(line)
    if not safe:
        print('guest failed without a recognized safe marker')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--has-failure':
        sys.exit(0 if has_fixed_failure(sys.argv[2]) else 1)
    main(sys.argv[1])
