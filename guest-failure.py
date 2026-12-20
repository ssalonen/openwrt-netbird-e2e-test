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
    'FAIL: baseline APK not installed',
    'FAIL: baseline NB_STATE_DIR lacks default.json',
    'FAIL: baseline daemon/CLI version unavailable',
    'FAIL: baseline daemon/CLI version mismatch',
    'FAIL: baseline state invalid',
    'FAIL: baseline overlay IP missing',
    'FAIL: baseline P2P transfer not established',
    'FAIL: host baseline peer identity checkpoint timed out',
    'FAIL: setup key was not removed before upgrade',
    'FAIL: candidate APK unavailable',
    'FAIL: insufficient guest disk space before APK upgrade',
    'FAIL: out of space during in-place APK upgrade',
    'FAIL: in-place APK upgrade transaction failed',
    'FAIL: candidate APK not installed',
    'FAIL: state invalid after APK upgrade',
    'FAIL: candidate daemon/CLI unavailable after keyless up',
    'FAIL: reboot checkpoint missing',
    'FAIL: setup key reappeared after reboot',
    'FAIL: candidate APK not retained across reboot',
    'FAIL: state invalid on same-disk reboot',
    'FAIL: candidate daemon/CLI version wrong after reboot',
    'FAIL: forced-relay daemon failed to start',
    'FAIL: state invalid in forced-relay phase',
    'FAIL: NetBird IP changed',
    'FAIL: NetBird state/profile continuity invalid',
    'FAIL: candidate daemon/CLI version mismatch',
    'FAIL: state invalid after restart',
    'FAIL: state invalid after P2P transfer',
    'FAIL: P2P target-peer transport or upgrade-p2p-nonce payload mismatch',
    'FAIL: Relayed target-peer transport or upgrade-relay-nonce payload mismatch',
    'FAIL: intermediate relay payload or transport invalid',
    'FAIL: intermediate daemon/CLI version mismatch',
    'FAIL: intermediate live daemon status unavailable',
    'FAIL: intermediate live daemon version unavailable',
    'FAIL: intermediate live daemon version mismatch',
    'FAIL: host server migration checkpoint timed out',
    'FAIL: final unforced daemon/CLI version mismatch',
    'FAIL: state invalid after server upgrade',
    'FAIL: final P2P payload or transport invalid',
    'FAIL: state invalid after final P2P transfer',
    'FAIL: final relay payload or transport invalid',
    'FAIL: state invalid after final relay transfer',
    'FAIL: final live daemon status unavailable',
    'FAIL: final live daemon/CLI versions invalid',
    'FAIL: final daemon/CLI version differs from candidate',
    'FAIL: final daemon version unavailable',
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
PARSER_CATEGORIES = {
    'E2E-PARSER-CATEGORY: ' + phase + '-' + category
    for phase in ('pre', 'post')
    for category in ('record-control', 'control-plane', 'peer-header-metadata',
                     'peer-field', 'target-state', 'outside-field', 'outside-section')
}
OUTSIDE_LABELS = {
    'E2E-OUTSIDE-LABEL: ' + phase + '-' + label
    for phase in ('pre', 'post')
    for label in ('os', 'daemon-version', 'cli-version', 'profile', 'management',
                  'signal', 'relays', 'nameservers', 'fqdn', 'netbird-ip',
                  'netbird-ipv6', 'interface-type', 'wireguard-port',
                  'quantum-resistance', 'lazy-connection', 'ssh-server',
                  'networks', 'session-expires', 'peers-count', 'unknown')
}
OUTSIDE_SECTIONS = {
    'E2E-OUTSIDE-SECTION: ' + phase + '-' + section
    for phase in ('pre', 'post')
    for section in ('events', 'relays', 'nameservers', 'ssh', 'heading', 'unknown')
}
SSH_REJECTIONS = {
    'E2E-SSH-REJECTION: ' + phase + '-' + shape
    for phase in ('pre', 'post')
    for shape in ('ssh-entry-shape', 'ssh-continuation-shape', 'ssh-transition-unknown')
}
SSH_LINE_CLASSES = {
    'E2E-SSH-LINE-CLASS: ' + phase + '-' + kind
    for phase in ('pre', 'post')
    for kind in ('public-label-missing-separator', 'other-colon-line', 'noncolon-line')
}
FETCH_REASONS = {
    'management-not-connected', 'signal-not-connected',
    'target-ip-not-in-status', 'required-transport-not-in-status',
    'target-transport-parser-rejected', 'payload-unavailable-or-transport-changed',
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


PHASE_MARKERS = (
    'E2E-BASELINE-VERSION:', 'UPGRADE-BASELINE-P2P-PASS', 'UPGRADE-BASELINE-READY',
    'UPGRADE-IN-PLACE-PASS', 'UPGRADE-IP-PASS', 'UPGRADE-STATE-PASS',
    'UPGRADE-KEYLESS-PASS', 'UPGRADE-P2P-PASS', 'UPGRADE-REBOOT-PASS',
    'E2E-CLIENT-VERSION:', 'UPGRADE-RELAY-PASS', 'UPGRADE-CLIENT-PHASE-READY',
    'UPGRADE-SERVER-P2P-PASS', 'UPGRADE-SERVER-RELAY-PASS',
    'E2E-GUEST-VERSION:', 'VERSION-UPGRADE-PASS',
)


def lf_records(path):
    # Ignore unterminated tails; strip at most one CR only when matching a record.
    return Path(path).read_bytes().split(b'\n')[:-1]


def observed_phases(path):
    observed = []
    versions = {}
    for record in lf_records(path):
        line = record.removesuffix(b'\r').decode('ascii', errors='replace')
        if any(line.startswith(prefix) for prefix in ('E2E-BASELINE-VERSION:',
                                                      'E2E-CLIENT-VERSION:', 'E2E-GUEST-VERSION:')):
            if not re.fullmatch(r'(E2E-BASELINE-VERSION|E2E-CLIENT-VERSION|E2E-GUEST-VERSION): [0-9]+\.[0-9]+\.[0-9]+', line):
                return None, None
            marker, value = line.split(': ', 1)
            observed.append(marker + ':')
            versions[marker] = value
        elif line in PHASE_MARKERS:
            observed.append(line)
    return tuple(observed), versions


def verify_phases(path):
    observed, _ = observed_phases(path)
    if observed != PHASE_MARKERS:
        print('guest phase markers invalid', file=sys.stderr)
        return 1
    return 0


def verify_client_prefix(path, baseline, candidate):
    observed, versions = observed_phases(path)
    prefix = PHASE_MARKERS[:PHASE_MARKERS.index('UPGRADE-CLIENT-PHASE-READY') + 1]
    if (observed != prefix or versions != {'E2E-BASELINE-VERSION': baseline,
                                            'E2E-CLIENT-VERSION': candidate} or
            not all(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', value) for value in (baseline, candidate))):
        print('guest client phase invalid', file=sys.stderr)
        return 1
    return 0


def has_client_ready(path):
    try:
        return any(record.removesuffix(b'\r') == b'UPGRADE-CLIENT-PHASE-READY'
                   for record in lf_records(path))
    except OSError:
        return False


def has_fixed_failure(path):
    # Only LF-terminated records count; CR is allowed once, immediately before LF.
    # splitlines() would turn embedded CR/VT/FF or an unterminated tail into false evidence.
    try:
        records = lf_records(path)
    except OSError:
        return False
    fixed = {marker.encode('ascii') for marker in FAILURES}
    return any(record.removesuffix(b'\r') in fixed for record in records)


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
    markers = STAGES | FAILURES | {'E2E-FETCH-DIAG: ' + reason for reason in FETCH_REASONS}
    fixed = {entry.encode('ascii') for entry in markers | TRANSPORT_DIAGNOSTICS | PARSER_CATEGORIES | OUTSIDE_LABELS}
    sections = {entry.encode('ascii') for entry in OUTSIDE_SECTIONS}
    candidate = re.compile(rb'E2E-CANDIDATE-ACTUAL: (?:unavailable|[0-9]+\.[0-9]+\.[0-9]+ [0-9]+\.[0-9]+\.[0-9]+)')
    safe = []
    raw_records = lf_records(path)
    records = [raw.removesuffix(b'\r') for raw in raw_records]
    first_failure = next((index for index, record in enumerate(records)
                          if record.startswith(b'FAIL: ')), None)
    paired_stage = paired_server_stage(raw_records, records, first_failure)
    paired_section = None
    paired_ssh = None
    paired_line_class = None
    if first_failure is not None and first_failure >= 5 and records[first_failure] == b'FAIL: status-transport-invalid':
        diag, category, section, shape, line_class = records[first_failure - 5:first_failure]
        for phase in (b'pre', b'post'):
            if (diag == b'E2E-TRANSPORT-DIAG: ' + phase + b'-parser-rejected'
                    and category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                    and section == b'E2E-OUTSIDE-SECTION: ' + phase + b'-ssh'
                    and shape == b'E2E-SSH-REJECTION: ' + phase + b'-ssh-transition-unknown'
                    and line_class in {entry.encode('ascii') for entry in SSH_LINE_CLASSES}
                    and line_class.startswith(b'E2E-SSH-LINE-CLASS: ' + phase + b'-')):
                paired_section = first_failure - 3
                paired_ssh = first_failure - 2
                paired_line_class = first_failure - 1
    if paired_line_class is None and first_failure is not None and first_failure >= 3 and records[first_failure] == b'FAIL: status-transport-invalid':
        diag, category, section = records[first_failure - 3:first_failure]
        for phase in (b'pre', b'post'):
            if (diag == b'E2E-TRANSPORT-DIAG: ' + phase + b'-parser-rejected'
                    and category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                    and section in sections and section.startswith(b'E2E-OUTSIDE-SECTION: ' + phase + b'-')):
                paired_section = first_failure - 1
    if paired_line_class is None and first_failure is not None and first_failure >= 4 and records[first_failure] == b'FAIL: status-transport-invalid':
        diag, category, section, shape = records[first_failure - 4:first_failure]
        for phase in (b'pre', b'post'):
            if (diag == b'E2E-TRANSPORT-DIAG: ' + phase + b'-parser-rejected'
                    and category == b'E2E-PARSER-CATEGORY: ' + phase + b'-outside-section'
                    and section == b'E2E-OUTSIDE-SECTION: ' + phase + b'-ssh'
                    and shape in {entry.encode('ascii') for entry in SSH_REJECTIONS}
                    and shape.startswith(b'E2E-SSH-REJECTION: ' + phase + b'-')):
                paired_section = first_failure - 2
                paired_ssh = first_failure - 1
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
    for index, record in enumerate(records):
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
        if index in (paired_section, paired_ssh, paired_line_class):
            safe.append(record.decode('ascii'))
            continue
        if ((record in fixed and record not in (b'UPGRADE-STAGE: server-p2p-proof',
                                                b'UPGRADE-STAGE: server-relay-proof'))
                or candidate.fullmatch(record)):
            safe.append(record.decode('ascii'))
    excerpt = safe[-8:]
    chain_start = (stage_chain_start if stage_chain_start is not None else
                   payload_chain_start if payload_chain_start is not None else version_chain_start)
    if chain_start is not None:
        # Retain the validated first terminal chain intact, then take the newest
        # independent allowlisted records without changing their original order.
        length = (3 if stage_chain_start is not None else
                  (3 if paired_fetch_class is not None else 2)
                  if payload_chain_start is not None else version_chain_length)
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
    if len(sys.argv) == 3 and sys.argv[1] == '--verify-phases':
        sys.exit(verify_phases(sys.argv[2]))
    if len(sys.argv) == 5 and sys.argv[1] == '--verify-client-prefix':
        sys.exit(verify_client_prefix(*sys.argv[2:]))
    if len(sys.argv) == 3 and sys.argv[1] == '--has-client-ready':
        sys.exit(0 if has_client_ready(sys.argv[2]) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == '--has-failure':
        sys.exit(0 if has_fixed_failure(sys.argv[2]) else 1)
    main(sys.argv[1])
