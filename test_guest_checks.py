"""Synthetic, private-data-safe tests of guest-only proof primitives."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from guest_checks import (
    GuestFailure,
    StateSnapshot,
    installed_package,
    parse_versions,
    target_idle,
    target_transport,
    target_state,
    ParserRejection,
    OutsideFieldLabel,
    OutsideSection,
    SSHRejection,
    outside_field_label,
)

SECRET = 'SyntheticPrivateKeyNeverShow1234='


def status(kind='P2P'):
    return ('Peers detail:\n other.example.invalid:\n  NetBird IP: 100.99.1.4\n'
            '  Status: Connected -- detail --\n  Connection type: Relayed\n'
            ' reference.example.invalid:\n  NetBird IP: 100.99.1.3/16\n'
            f'  Status: Connected -- detail --\n  Connection type: {kind}\n'
            'OS: linux/amd64\nDaemon version: 0.82.0\nCLI version: 0.84.0\n'
            'Management: Connected to http://192.0.2.1\nSignal: Connected to http://192.0.2.1\n')


def full_detail_status(kind='Idle', events='Events: No events recorded\n'):
    """v0.82.0 FullDetailSummary/GeneralSummary-shaped fixture; IPs are synthetic."""
    # netbird v0.82.0 client/status/status.go:596-655,803-825;
    # client/status/status_test.go:530-590 and client/status/event.go:38-68.
    state = 'Idle' if kind == 'Idle' else 'Connected'
    connection = '-' if kind == 'Idle' else kind
    return ('Peers detail:\n reference.example.invalid:\n'
            '  NetBird IP: 100.99.1.3/16\n  Public key: synthetic-public-key\n'
            f'  Status: {state}\n  -- detail --\n  Connection type: {connection}\n'
            '  ICE candidate (Local/Remote): -/-\n'
            '  ICE candidate endpoints (Local/Remote): -/-\n'
            '  Relay server address: \n  Last connection update: 2 seconds ago\n'
            '  Last WireGuard handshake: -\n  Transfer status (received/sent) 0 B/0 B\n'
            '  Quantum resistance: false\n  Networks: -\n  Latency: 10ms\n'
            + events + 'OS: linux/amd64\nDaemon version: 0.82.0\nCLI version: 0.82.0\n'
            'Profile: \nManagement: Connected to management.example.invalid:443\n'
            'Signal: Connected to signal.example.invalid:443\n'
            'Relays: \n  [stun:relay.example.invalid:3478] is Available\n'
            'Nameservers: \n  [192.0.2.53:53] for [.] is Available\n'
            'FQDN: guest.example.invalid\nNetBird IP: 100.99.1.2/16\n'
            'NetBird IPv6: fd00::2\nInterface type: Kernel\nWireguard port: 51820\n'
            'Quantum resistance: false\nLazy connection: false\nSSH Server: Disabled\n'
            'Networks: 10.10.0.0/24\nPeers count: 1/1 Connected\n')


def assert_failure(case, action):
    with case.assertRaises(GuestFailure) as caught:
        action()
    case.assertRegex(str(caught.exception), r'^[a-z][a-z0-9_-]+$')
    case.assertNotIn(SECRET, str(caught.exception))
    case.assertNotIn('100.99.1', str(caught.exception))


class GuestChecksTests(unittest.TestCase):
    failure = assert_failure

    def test_outside_section_tracks_source_boundary_without_status_content(self):
        base = full_detail_status('P2P')
        cases = (
            (base.replace('Events: No events recorded', 'Events:\n  malformed ' + SECRET), 'events'),
            (base.replace('Events: No events recorded', 'Events: ' + SECRET), 'heading'),
            (base.replace('Events: No events recorded', 'Events:\nOS: linux/amd64'), 'events'),
            (base.replace('  [stun:relay.example.invalid:3478] is Available', '  malformed ' + SECRET), 'relays'),
            (base.replace('  [192.0.2.53:53] for [.] is Available', '  malformed ' + SECRET), 'nameservers'),
            (base.replace('SSH Server: Disabled', 'SSH Server: Enabled\n  malformed ' + SECRET), 'ssh'),
            (base.replace('Relays: \n', 'Relays: ' + SECRET + '\n'), 'heading'),
            (base.replace('  [stun:relay.example.invalid:3478] is Available',
                          'Nameservers: ' + SECRET), 'relays'),
            (base.replace('  [192.0.2.53:53] for [.] is Available',
                          'SSH Server: ' + SECRET), 'nameservers'),
            (base + 'Events: No events recorded\n', 'unknown'),
        )
        for sample, expected in cases:
            for newline in ('\n', '\r\n'):
                with self.subTest(section=expected, newline=repr(newline)):
                    with self.assertRaises(GuestFailure) as caught:
                        target_state(sample.replace('\n', newline), '100.99.1.3')
                    error = caught.exception
                    self.assertEqual(error.category, ParserRejection.OUTSIDE_SECTION)
                    self.assertEqual(error.outside_section.value, expected)
                    self.assertIsNone(error.outside_label)
                    self.assertNotIn(SECRET, repr(error))
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_SECTION,
                         outside_section=SECRET)
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_FIELD,
                         outside_section=OutsideSection.EVENTS)
        with self.assertRaises(ValueError):
            GuestFailure('payload-invalid', outside_section=OutsideSection.UNKNOWN)

    def test_outside_field_label_is_closed_and_only_attached_at_actual_rejection(self):
        base = full_detail_status('P2P')
        labels = (('OS', 'os'), ('Daemon version', 'daemon-version'),
                  ('CLI version', 'cli-version'), ('Profile', 'profile'),
                  ('Management', 'management'), ('Signal', 'signal'),
                  ('Relays', 'relays'), ('Nameservers', 'nameservers'),
                  ('FQDN', 'fqdn'), ('NetBird IP', 'netbird-ip'),
                  ('NetBird IPv6', 'netbird-ipv6'), ('Interface type', 'interface-type'),
                  ('Wireguard port', 'wireguard-port'),
                  ('Quantum resistance', 'quantum-resistance'),
                  ('Lazy connection', 'lazy-connection'), ('SSH Server', 'ssh-server'),
                  ('Networks', 'networks'), ('Session expires', 'session-expires'),
                  ('Peers count', 'peers-count'))
        for label, fixed in labels + (('Unexpected label', 'unknown'),):
            for newline in ('\n', '\r\n'):
                with self.subTest(label=label, newline=repr(newline)):
                    line = label + ': ' + SECRET + '='
                    self.assertEqual(outside_field_label(line).value, fixed)
                    if label not in ('Profile', 'Management', 'Signal', 'Relays', 'Nameservers', 'SSH Server'):
                        with self.assertRaises(GuestFailure) as caught:
                            target_state((base + line + '\n').replace('\n', newline), '100.99.1.3')
                        self.assertEqual(caught.exception.category, ParserRejection.OUTSIDE_FIELD)
                        self.assertEqual(caught.exception.outside_label.value, fixed)
                        self.assertNotIn(SECRET, repr(caught.exception))
        for malformed in ('OS:' + SECRET, 'OS : ' + SECRET, 'OS\t: ' + SECRET,
                          'OS: ' + SECRET + '\x00', SECRET + ': ' + SECRET):
            with self.subTest(malformed=malformed):
                with self.assertRaises(GuestFailure) as caught:
                    target_state(base + malformed + '\n', '100.99.1.3')
                self.assertEqual(caught.exception.outside_label,
                                 None if '\x00' in malformed else OutsideFieldLabel.UNKNOWN)
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_FIELD, SECRET)
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.PEER_FIELD, OutsideFieldLabel.OS)
        with self.assertRaises(ValueError):
            GuestFailure('payload-invalid', outside_label=OutsideFieldLabel.OS)

    def test_strict_rejection_categories_do_not_expose_status(self):
        base = full_detail_status('P2P')
        cases = (
            (base.replace('Status: Connected', 'Status: Connected\x00' + SECRET), 'record-control'),
            (base[:-1], 'record-control'),
            (base.replace('Signal: Connected', 'Signal: Disconnected'), 'control-plane'),
            (base.replace('Management: Connected to management.example.invalid:443\n', ''), 'control-plane'),
            (base.replace('reference.example.invalid:', 'bad peer:'), 'peer-header-metadata'),
            (base.replace('Public key: synthetic-public-key', 'Mystery: ' + SECRET), 'peer-header-metadata'),
            (base.replace('NetBird IP: 100.99.1.3/16', 'NetBird IP: invalid'), 'peer-field'),
            (base.replace('Connection type: P2P', 'Connection type: ' + SECRET), 'peer-field'),
            (base.replace('Status: Connected', 'Status: Idle'), 'target-state'),
            (base.replace('OS: linux/amd64', 'OS: ' + SECRET), 'outside-field'),
            (base.replace('  [stun:relay.example.invalid:3478] is Available', '  malformed ' + SECRET), 'outside-section'),
            (base.replace('  [192.0.2.53:53] for [.] is Available', '  malformed ' + SECRET), 'outside-section'),
            (base.replace('Events: No events recorded', 'Events:\n  malformed ' + SECRET), 'outside-section'),
            (base.replace('SSH Server: Disabled', 'SSH Server: Enabled\n  malformed ' + SECRET), 'outside-section'),
        )
        for sample, category in cases:
            with self.subTest(category=category, sample=sample):
                with self.assertRaises(GuestFailure) as caught:
                    target_transport(sample, '100.99.1.3')
                self.assertEqual(caught.exception.code, 'status-transport-invalid')
                self.assertIsInstance(caught.exception.category, ParserRejection)
                self.assertEqual(caught.exception.category.value, category)
                self.assertNotIn(SECRET, repr(caught.exception))
        missing = base.replace('NetBird IP: 100.99.1.3/16', 'NetBird IP: 100.99.1.8/16')
        self.assertIsNone(target_state(missing, '100.99.1.3'))

    def test_source_valid_outer_network_routes_preserve_exact_target_proof(self):
        # NetString emits CIDR or comma-joined domains; GeneralSummary joins routes.
        routes = ('-', '10.10.0.0/24', '2001:db8::/64', 'example.com',
                  '*.example.com', 'team_zone.example.com', 'bücher.example',
                  'हिंदी.भारत', '*.हिंदी.भारत', 'a\u0301.example',
                  '10.10.0.0/24, example.com',
                  '*.example.com, team_zone.example.com, हिंदी.भारत')
        for route in routes:
            for kind in ('Idle', 'P2P', 'Relayed'):
                for newline in ('\n', '\r\n'):
                    with self.subTest(route=route, kind=kind, newline=repr(newline)):
                        sample = full_detail_status(kind).replace(
                            'Networks: 10.10.0.0/24', 'Networks: ' + route).replace('\n', newline)
                        self.assertEqual(target_state(sample, '100.99.1.3'), kind)
                        self.assertIsNone(target_state(sample, '100.99.1.9'))

    def test_outer_network_routes_reject_invalid_values_and_no_proof_shortcuts(self):
        base = full_detail_status('P2P')
        for route in ('', ' ', ',example.com', 'example.com,', 'example.com, ',
                      'example.com,other.example', 'example.com,,other.com',
                      'example.com,  other.com', 'example.com, rogue: injected',
                      'example.com\nrogue.example.invalid:', 'example.com\r' + SECRET,
                      'example.com\x00' + SECRET, 'example.com\x1b' + SECRET,
                      'example.com, SECRET=' + SECRET, 'emoji🙂.example',
                      '*.', 'example..com', '-, example.com', 'example.com, -',
                      'a' * 4097 + '.example'):
            with self.subTest(route=route):
                sample = base.replace('Networks: 10.10.0.0/24', 'Networks: ' + route)
                with self.assertRaises(GuestFailure) as caught:
                    target_transport(sample, '100.99.1.3')
                self.assertEqual(caught.exception.code, 'status-transport-invalid')
                self.assertNotIn(SECRET, repr(caught.exception))
        for route in ('example.com', 'हिंदी.भारत'):
            sample = base.replace('Networks: 10.10.0.0/24', 'Networks: ' + route)
            self.assertIsNone(target_state(sample, '100.99.1.9'))
            self.failure(lambda sample=sample: target_transport(sample, '100.99.1.9'))
            for position in ('before', 'after'):
                for transport in ('P2P', 'Relayed'):
                    with self.subTest(route=route, position=position, transport=transport):
                        with_nonce = sample.replace('Connection type: P2P',
                                                    'Connection type: ' + transport)
                        extra = 'Networks: ' + SECRET + '=\n'
                        bad = extra + with_nonce if position == 'before' else with_nonce + extra
                        self.failure(lambda bad=bad: target_transport(bad, '100.99.1.3'))

    def test_detail_exit_attributes_known_field_reject_without_accepting_it(self):
        base = full_detail_status('P2P')
        for section_line, invalid, label in (
                ('SSH Server: Disabled', 'Networks: ' + SECRET + '=', OutsideFieldLabel.NETWORKS),
                ('  [stun:relay.example.invalid:3478] is Available',
                 'FQDN: ' + SECRET + '=', OutsideFieldLabel.FQDN),
                ('  [192.0.2.53:53] for [.] is Available',
                 'Wireguard port: bad', OutsideFieldLabel.WIREGUARD_PORT)):
            sample = base.replace(section_line, section_line + '\n' + invalid)
            for newline in ('\n', '\r\n'):
                with self.subTest(label=label, newline=repr(newline)):
                    with self.assertRaises(GuestFailure) as caught:
                        target_transport(sample.replace('\n', newline), '100.99.1.3')
                    self.assertEqual(caught.exception.category, ParserRejection.OUTSIDE_FIELD)
                    self.assertEqual(caught.exception.outside_label, label)
                    self.assertIsNone(caught.exception.outside_section)
                    self.assertNotIn(SECRET, repr(caught.exception))
        for line in ('  malformed ' + SECRET, 'Unexpected: ' + SECRET):
            with self.subTest(line=line):
                with self.assertRaises(GuestFailure) as caught:
                    target_transport(base.replace('SSH Server: Disabled',
                                                  'SSH Server: Enabled\n' + line), '100.99.1.3')
                self.assertEqual(caught.exception.category, ParserRejection.OUTSIDE_SECTION)
                self.assertEqual(caught.exception.outside_section, OutsideSection.SSH)

    def test_ssh_rejection_shape_is_closed_and_never_accepts_malformed_lines(self):
        base = full_detail_status('P2P')
        valid = base.replace('SSH Server: Disabled',
                             'SSH Server: Enabled (1 active session)\n'
                             '  [user@192.0.2.1:22] session-id\n'
                             '    Opened: now')
        for newline in ('\n', '\r\n'):
            self.assertEqual(target_state(valid.replace('\n', newline), '100.99.1.3'), 'P2P')
        cases = (
            ('  [[2001:db8::1]:22] session-id', 'ssh-entry-shape'),
            ('  [' + SECRET + ' malformed', 'ssh-entry-shape'),
            ('  malformed ' + SECRET, None),
            ('   [' + SECRET + ' malformed', None),
            ('\tmalformed ' + SECRET, None),
            ('    ' + SECRET + ' continuation', 'ssh-continuation-shape'),
            ('Networks' + SECRET, 'ssh-transition-unknown'),
            ('Unknown: ' + SECRET, 'ssh-transition-unknown'),
        )
        for line, expected in cases:
            for newline in ('\n', '\r\n'):
                with self.subTest(line=line, newline=repr(newline)):
                    sample = base.replace('SSH Server: Disabled', 'SSH Server: Enabled\n' + line)
                    with self.assertRaises(GuestFailure) as caught:
                        target_state(sample.replace('\n', newline), '100.99.1.3')
                    error = caught.exception
                    self.assertEqual(error.code, 'status-transport-invalid')
                    self.assertEqual(error.category, ParserRejection.OUTSIDE_SECTION)
                    self.assertEqual(error.outside_section, OutsideSection.SSH)
                    self.assertEqual(error.ssh_rejection,
                                     SSHRejection(expected) if expected is not None else None)
                    self.assertNotIn(SECRET, repr(error))
        from typing import cast
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_SECTION,
                         outside_section=OutsideSection.SSH, ssh_rejection=cast(SSHRejection, SECRET))
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_FIELD,
                         ssh_rejection=SSHRejection.ENTRY_SHAPE)

    def test_unknown_ssh_transition_has_closed_line_class_without_accepting_it(self):
        from guest_checks import SSHLineClass
        base = full_detail_status('P2P')
        for line, expected in (
            ('Networks:' + SECRET, SSHLineClass.PUBLIC_LABEL_MISSING_SEPARATOR),
            ('OS:' + SECRET, SSHLineClass.PUBLIC_LABEL_MISSING_SEPARATOR),
            ('Unknown: ' + SECRET, SSHLineClass.OTHER_COLON_LINE),
            ('run --token=' + SECRET, SSHLineClass.NONCOLON_LINE),
        ):
            for newline in ('\n', '\r\n'):
                with self.subTest(expected=expected, newline=repr(newline)):
                    invalid = base.replace('SSH Server: Disabled', 'SSH Server: Enabled\n' + line)
                    with self.assertRaises(GuestFailure) as caught:
                        target_state(invalid.replace('\n', newline), '100.99.1.3')
                    self.assertEqual(caught.exception.ssh_rejection, SSHRejection.TRANSITION_UNKNOWN)
                    self.assertEqual(caught.exception.ssh_line_class, expected)
                    self.assertNotIn(SECRET, repr(caught.exception))
        for suffix in ('\r\r\n', '\x00\n', ''):
            invalid = base.split('SSH Server: Disabled')[0] + 'SSH Server: Enabled\nNetworks:' + SECRET + suffix
            with self.assertRaises(GuestFailure) as caught:
                target_state(invalid, '100.99.1.3')
            self.assertIsNone(caught.exception.ssh_line_class)
        with self.assertRaises(ValueError):
            GuestFailure('status-transport-invalid', ParserRejection.OUTSIDE_SECTION,
                         outside_section=OutsideSection.SSH,
                         ssh_rejection=SSHRejection.ENTRY_SHAPE,
                         ssh_line_class=SSHLineClass.NONCOLON_LINE)

    def test_upstream_full_detail_accepts_idle_and_connected_target(self):
        for kind in ('Idle', 'P2P', 'Relayed'):
            for newline in ('\n', '\r\n'):
                with self.subTest(kind=kind, newline=repr(newline)):
                    sample = full_detail_status(kind).replace('\n', newline)
                    self.assertEqual(target_idle(sample, '100.99.1.3'), kind == 'Idle')
                    if kind == 'Idle':
                        self.failure(lambda sample=sample: target_transport(sample, '100.99.1.3'))
                    else:
                        self.assertEqual(target_transport(sample, '100.99.1.3'), kind)

    def test_outer_ipv6_bare_and_cidr_preserve_strict_target_state(self):
        # The renderer can print Address().IPv6String() with its /prefix.
        for value in ('fd00::2', 'fd00:1234::1/64', '::/0',
                      '2001:db8:0:1:2:3:4:5/128'):
            for kind in ('Idle', 'P2P', 'Relayed'):
                for newline in ('\n', '\r\n'):
                    with self.subTest(value=value, kind=kind, newline=repr(newline)):
                        sample = full_detail_status(kind).replace(
                            'NetBird IPv6: fd00::2', 'NetBird IPv6: ' + value).replace('\n', newline)
                        self.assertEqual(target_state(sample, '100.99.1.3'), kind)

    def test_malformed_or_duplicate_outer_ips_never_certify_target(self):
        base = full_detail_status('P2P')
        invalid_v6 = ('fd00::2/129', 'fd00::2/-1', 'fd00::2/', 'fd00::2/1/2',
                      'fd00::2/N/A', 'N/A', 'fd00::2%eth0', '::ffff:192.0.2.1',
                      'fd00:::2', 'fd00::2::3', 'fd00:1:2:3:4:5:6:7:8',
                      'fd00:1:2:3:4:5:6', '12345::', 'fd00::2 ' + SECRET,
                      'fd00::2\r\r', 'fd00::2\x00' + SECRET)
        for value in invalid_v6:
            with self.subTest(value=value):
                with self.assertRaises(GuestFailure) as caught:
                    target_transport(base.replace('NetBird IPv6: fd00::2',
                                                  'NetBird IPv6: ' + value), '100.99.1.3')
                self.assertEqual(caught.exception.code, 'status-transport-invalid')
                self.assertNotIn(SECRET, repr(caught.exception))
        for label, value in (('NetBird IPv6', 'fd00::3/64'),
                             ('NetBird IP', '100.99.1.9/16')):
            for position in ('before', 'after'):
                with self.subTest(label=label, position=position):
                    extra = label + ': ' + value + '\n'
                    sample = extra + base if position == 'before' else base + extra
                    with self.assertRaises(GuestFailure) as caught:
                        target_idle(sample.replace('Status: Connected', 'Status: Idle').replace(
                            'Connection type: P2P', 'Connection type: -'), '100.99.1.3')
                    self.assertEqual(caught.exception.category, ParserRejection.OUTSIDE_FIELD)

        for detail in ('  [stun:relay.example.invalid:3478] is Available\n',
                       '  [192.0.2.53:53] for [.] is Available\n'):
            with self.subTest(detail=detail):
                sample = base.replace('NetBird IPv6: fd00::2\n', '').replace(
                    detail, detail + 'NetBird IPv6: fd00::9/64\n')
                with self.assertRaises(GuestFailure):
                    target_transport(sample, '100.99.1.3')

    def test_upstream_full_detail_optional_sections_keep_target_proof_strict(self):
        sample = full_detail_status('P2P').replace(
            '  [stun:relay.example.invalid:3478] is Available',
            '  [stun:relay.example.invalid:3478] is Unavailable, reason: context: deadline exceeded').replace(
            '  [192.0.2.53:53] for [.] is Available',
            '  [192.0.2.53:53] for [.] is Unavailable, reason: timeout').replace(
            'SSH Server: Disabled',
            'SSH Server: Enabled (1 active session)\n'
            '  [alice@192.0.2.1 -> bob] ls -l\n    192.0.2.10:8080 -> 192.0.2.20:80').replace(
            'Peers count: 1/1 Connected',
            'Session expires: 2026-12-12T12:00:00Z (in 2 hours)\nPeers count: 1/1 Connected')
        self.assertEqual(target_transport(sample, '100.99.1.3'), 'P2P')
        self.assertFalse(target_idle(sample, '100.99.1.3'))

    def test_upstream_available_nameserver_can_have_nonempty_reason(self):
        # status.go v0.82.0:484-506 derives enabled and error independently.
        for kind in ('Idle', 'P2P', 'Relayed'):
            for newline in ('\n', '\r\n'):
                with self.subTest(kind=kind, newline=repr(newline)):
                    sample = full_detail_status(kind).replace(
                        '  [192.0.2.53:53] for [.] is Available',
                        '  [192.0.2.53:53] for [.] is Available, reason: synthetic DNS warning'
                    ).replace('\n', newline)
                    self.assertEqual(target_idle(sample, '100.99.1.3'), kind == 'Idle')
                    if kind == 'Idle':
                        self.failure(lambda sample=sample: target_transport(sample, '100.99.1.3'))
                    else:
                        self.assertEqual(target_transport(sample, '100.99.1.3'), kind)

    def test_available_nameserver_reason_still_rejects_malformed_records(self):
        base = full_detail_status('P2P')
        old = '  [192.0.2.53:53] for [.] is Available'
        for replacement in (old + ', reason: ', old + ', reason: \x00secret',
                            old + ', reason: warning\rrogue',
                            old + ', reason: warning\n  rogue.example.invalid:',
                            old + ', why: synthetic', old + ', reason: warning\n  Mystery: secret'):
            with self.subTest(replacement=replacement):
                self.failure(lambda replacement=replacement: target_transport(
                    base.replace(old, replacement), '100.99.1.3'))

    def test_upstream_full_detail_events_are_structured_and_do_not_hide_rogue_lines(self):
        events = ('Events:\n  [INFO] NETWORK (synthetic-event-id)\n'
                  '    Message: connection updated\n    Time: 2 seconds ago\n'
                  '    Metadata: source: synthetic\n')
        sample = full_detail_status(events=events)
        self.assertTrue(target_idle(sample, '100.99.1.3'))
        for bad in (sample.replace('    Message: connection updated', '  rogue.example.invalid:'),
                    sample.replace('    Time: 2 seconds ago', 'Management: Disconnected'),
                    sample.replace('Relays: ', 'Relays: \n  rogue.example.invalid:'),
                    sample.replace('Nameservers: ', 'Nameservers: \n  Mystery: secret'),
                    sample + 'Signal: Disconnected\n'):
            with self.subTest(bad=bad):
                self.failure(lambda bad=bad: target_idle(bad, '100.99.1.3'))

    def test_upstream_idle_is_target_only_and_never_a_transport(self):
        idle = status().replace('Status: Connected -- detail --\n  Connection type: Relayed',
                                'Status: Idle\n  Connection type: -').replace(
            'Status: Connected -- detail --\n  Connection type: P2P',
            'Status: Idle\n  Connection type: -')
        for sample in (idle, idle.replace('\n', '\r\n')):
            self.assertTrue(target_idle(sample, '100.99.1.3'))
            self.failure(lambda sample=sample: target_transport(sample, '100.99.1.3'))
            self.assertFalse(target_idle(sample, '100.99.1.5'))

    def test_upstream_idle_with_legitimate_outer_status_lines_stays_idle(self):
        # Idle/- follow netbird v0.82.0 conn_status.go and status.go; the
        # remaining top-level lines mirror the repo's detailed-status fixture.
        idle = ('Management: Connected to https://management.example.invalid\n'
                'Signal: Connected to https://signal.example.invalid\n'
                'NetBird IP: 100.99.1.2/16\n'
                'Peers detail:\n reference.example.invalid:\n'
                ' NetBird IP: 100.99.1.3/16\n Public key: synthetic-public-key\n'
                ' Status: Idle\n Connection type: -\n'
                'OS: linux/amd64\nDaemon version: 0.82.0\nCLI version: 0.82.0\n')
        for sample in (idle, idle.replace('\n', '\r\n')):
            self.assertTrue(target_idle(sample, '100.99.1.3'))
            self.failure(lambda sample=sample: target_transport(sample, '100.99.1.3'))

    def test_idle_parser_rejects_malformed_duplicate_unknown_and_controls(self):
        idle = status().replace('Status: Connected -- detail --\n  Connection type: P2P',
                                'Status: Idle\n  Connection type: -')
        for bad in (idle.replace('reference.example.invalid:', 'bad peer:'),
                    idle.replace('Connection type: -', 'Connection type: -\n  Connection type: -'),
                    idle.replace('Status: Idle', 'Status: Idle\n  Status: Idle'),
                    idle.replace('Connection type: -', 'Connection type: -\n  Mystery: secret'),
                    idle.replace('Status: Idle', 'Status: Idle\x00'),
                    idle.replace('NetBird IP: 100.99.1.4', 'NetBird IP: invalid'),
                    idle.replace('Signal: Connected', 'Signal: Disconnected'),
                    idle.replace('Connection type: -', 'Connection type: Idle')):
            with self.subTest(bad=bad):
                self.failure(lambda bad=bad: target_idle(bad, '100.99.1.3'))

    def test_idle_rejects_conflicting_control_and_rogue_trailing_header(self):
        idle = status().replace('Status: Connected -- detail --\n  Connection type: P2P',
                                'Status: Idle\n  Connection type: -')
        for bad in (idle + 'Management: Disconnected\n',
                    idle + 'Signal: Disconnected\n',
                    idle + 'Management: Connected\n',
                    idle + 'Signal: Connected\n',
                    idle.replace('OS: linux/amd64', 'OS: linux/amd64\nrogue.example.invalid:'),
                    idle.replace('OS: linux/amd64', 'OS: linux/amd64\nrogue peer:'),
                    idle.replace('reference.example.invalid:', 'reference malformed')):
            with self.subTest(bad=bad):
                self.failure(lambda bad=bad: target_idle(bad, '100.99.1.3'))

    def test_connected_target_cannot_bypass_conflicting_control_after_peer_block(self):
        for bad in (status() + 'Signal: Disconnected\n',
                    status() + 'Management: Disconnected\n'):
            with self.subTest(bad=bad):
                self.failure(lambda bad=bad: target_transport(bad, '100.99.1.3'))

    def test_versions_are_exact_and_unique(self):
        self.assertEqual(parse_versions(status()), ('0.82.0', '0.84.0'))
        for malformed in (status().replace('Daemon version: 0.82.0', 'Daemon version: release-0.82.0'),
                          status().replace('CLI version: 0.84.0', ''),
                          status().replace('CLI version: 0.84.0', 'CLI version: 0.84.0\nCLI version: 0.84.0')):
            with self.subTest(malformed=malformed):
                self.failure(lambda: parse_versions(malformed + SECRET))

    def test_status_records_reject_embedded_controls_but_accept_crlf(self):
        self.assertEqual(parse_versions(status().replace('\n', '\r\n')), ('0.82.0', '0.84.0'))
        self.assertEqual(target_transport(status().replace('\n', '\r\n'), '100.99.1.3'), 'P2P')
        for control in ('\r', '\v', '\f', '\x00', '\x1b', '\x7f', '\x85', '\u2028'):
            with self.subTest(control=repr(control)):
                self.failure(lambda: parse_versions(status().replace('Daemon version: 0.82.0',
                                    'Daemon version:' + control + ' 0.82.0')))
                self.failure(lambda: target_transport(status().replace('NetBird IP: 100.99.1.3',
                                    'NetBird IP:' + control + ' 100.99.1.3'), '100.99.1.3'))
        self.failure(lambda: parse_versions(status().replace('CLI version: 0.84.0',
                                    'CLI version: 0.84.0\rX')))

    def test_transport_requires_one_connected_target_and_control_plane(self):
        self.assertEqual(target_transport(status(), '100.99.1.3'), 'P2P')
        self.assertEqual(target_transport(status('Relayed'), '100.99.1.3'), 'Relayed')
        for malformed in (status().replace('Signal: Connected', 'Signal: Disconnected'),
                          status().replace('reference.example.invalid:', 'wrong peer:'),
                          status().replace('NetBird IP: 100.99.1.3/16', 'NetBird IP: 100.99.1.5/16'),
                          status().replace('OS: linux/amd64',
                              ' duplicate.example.invalid:\n  NetBird IP: 100.99.1.3\n'
                              '  Status: Connected\n  Connection type: P2P\nOS: linux/amd64'),
                          status('Idle')):
            with self.subTest(malformed=malformed):
                self.failure(lambda: target_transport(malformed + SECRET, '100.99.1.3'))
        self.failure(lambda: target_transport(status() + SECRET, '100.*.1.3'))

    def test_malformed_peer_header_and_duplicate_even_invalid_fields_fail(self):
        for bad in (status().replace('reference.example.invalid:', 'reference malformed:'),
                    status().replace('Status: Connected -- detail --\n  Connection type: P2P\nOS:',
                                     'Status: Disconnected\n  Status: Connected\n  Connection type: P2P\nOS:'),
                    status().replace('Connection type: P2P\nOS:',
                                     'Connection type: Idle\n  Connection type: P2P\nOS:'),
                    status().replace('NetBird IP: 100.99.1.3/16',
                                     'NetBird IP: invalid\n  NetBird IP: 100.99.1.3/16')):
            with self.subTest(bad=bad):
                self.failure(lambda: target_transport(bad, '100.99.1.3'))

    def test_malformed_header_without_colon_cannot_alias_previous_peer(self):
        bad = ('Peers detail:\n other.example.invalid:\n reference malformed\n'
               '  NetBird IP: 100.99.1.3/16\n  Status: Connected -- detail --\n'
               '  Connection type: P2P\nOS: linux/amd64\n'
               'Management: Connected\nSignal: Connected\n')
        self.failure(lambda: target_transport(bad, '100.99.1.3'))
        self.failure(lambda: target_transport(status().replace(
            'reference.example.invalid:', 'reference.example.invalid:\n  unexpected peer heading'),
            '100.99.1.3'))

    def test_target_peer_with_legitimate_metadata_remains_measurable(self):
        expanded = status().replace('  Status: Connected -- detail --\n  Connection type: P2P',
                                    '  Public key: synthetic-public-key\n'
                                    '  Last WireGuard handshake: 2 seconds ago\n'
                                    '  Status: Connected -- detail --\n'
                                    '  Connection type: P2P\n'
                                    '  Transfer status (received/sent): 4 B/8 B')
        self.assertEqual(target_transport(expanded, '100.99.1.3'), 'P2P')
        self.assertEqual(target_transport(expanded.replace('\n', '\r\n'), '100.99.1.3'), 'P2P')
        netbird_detail = ('Peers detail:\n reference.example.invalid:\n NetBird IP: 100.99.1.3/16\n'
                          ' NetBird IPv6: fd00::1\n Public key: synthetic-public-key\n'
                          ' Status: Connected\n -- detail --\n Connection type: P2P\n'
                          ' Direct: true\n ICE candidate (Local/Remote): host/host\n'
                          ' ICE candidate endpoints (Local/Remote): -/-\n Relay server address: \n'
                          ' Last connection update: 2 seconds ago\n Last WireGuard handshake: -\n'
                          ' Transfer status (received/sent) 4 B/8 B\n Quantum resistance: false\n'
                          ' Networks: -\n Latency: 10ms\nOS: linux/amd64\n'
                          'Management: Connected\nSignal: Connected\n')
        self.assertEqual(target_transport(netbird_detail, '100.99.1.3'), 'P2P')

    def test_apk_inventory_requires_one_exact_name_version_release(self):
        db = 'P:netbird\nV:0.82.0-r1\nA:x86_64\n\nP:other\nV:1-r1\n'
        self.assertEqual(installed_package(db, 'netbird'), ('0.82.0', '1'))
        self.assertNotEqual(installed_package(db.replace('r1', 'r2', 1), 'netbird'),
                            ('0.82.0', '1'))
        for malformed in (db.replace('P:netbird', 'P:netbird-extra'),
                          db + '\nP:netbird\nV:0.82.0-r1\n',
                          db.replace('V:0.82.0-r1', 'V:0.82.0-r1\nV:0.84.0-r1'),
                          db.replace('V:0.82.0-r1', 'V:release-0.82.0-r1')):
            with self.subTest(malformed=malformed):
                self.failure(lambda: installed_package(malformed + SECRET, 'netbird'))
        self.failure(lambda: installed_package(db + SECRET, 'missing'))


class StateTests(unittest.TestCase):
    failure = assert_failure
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.config = {'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'http', 'Host': '192.0.2.1'}}
        self.save()

    def save(self):
        (self.root / 'default.json').write_text(json.dumps(self.config))

    def test_rewrite_preserves_private_identity_and_url_but_key_change_fails(self):
        snapshot = StateSnapshot.capture(self.root)
        self.config['ExtraMigrationField'] = True
        self.save()
        snapshot.verify(self.root, migrated=False)
        self.config['PrivateKey'] = 'ChangedSecretNeverShow5678='
        self.save()
        self.failure(lambda: snapshot.verify(self.root, migrated=False))

    def test_migrated_directory_must_persist_by_inode(self):
        snapshot = StateSnapshot.capture(self.root)
        snapshot.verify(self.root, migrated=False)
        self.failure(lambda: snapshot.verify(self.root, migrated=True))
        (self.root / 'profiles.v1').mkdir()
        snapshot.verify(self.root, migrated=True)
        old = self.root / 'profiles.old'
        (self.root / 'profiles.v1').rename(old)
        (self.root / 'profiles.v1').mkdir()
        self.failure(lambda: snapshot.verify(self.root, migrated=True))

    def test_existing_directory_and_stored_json_must_remain_valid(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        (profiles / 'other.json').write_text('{"a": 1}')
        snapshot = StateSnapshot.capture(self.root)
        snapshot.verify(self.root, migrated=True)
        (profiles / 'other.json').write_text('{bad ' + SECRET)
        self.failure(lambda: snapshot.verify(self.root, migrated=True))
        (profiles / 'other.json').write_text('{}')
        profiles.rename(self.root / 'old-profiles')
        profiles.mkdir()
        self.failure(lambda: snapshot.verify(self.root, migrated=True))

    def test_malformed_and_symlinked_state_never_leaks(self):
        for bad in ({'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'ftp', 'Host': 'x'}},
                    {'PrivateKey': SECRET, 'ManagementURL': {'Scheme': 'https', 'Host': ''}},
                    {'PrivateKey': 'bad ' + SECRET, 'ManagementURL': {'Scheme': 'https', 'Host': 'x'}}):
            self.save()
            (self.root / 'default.json').write_text(json.dumps(bad))
            self.failure(lambda: StateSnapshot.capture(self.root))
        self.save()
        (self.root / 'default.json').rename(self.root / 'original')
        (self.root / 'default.json').symlink_to(self.root / 'original')
        self.failure(lambda: StateSnapshot.capture(self.root))

    def test_profile_symlink_and_invalid_migration_marker_fail(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        (profiles / '.migrated').write_text('{invalid ' + SECRET)
        with self.assertRaises(GuestFailure) as caught:
            StateSnapshot.capture(self.root)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(SECRET, str(caught.exception))
        (profiles / '.migrated').write_text('{}')
        (profiles / 'extra.json').symlink_to(profiles / '.migrated')
        self.failure(lambda: StateSnapshot.capture(self.root))
        (profiles / 'extra.json').unlink()
        profiles.rename(self.root / 'actual-profiles')
        profiles.symlink_to(self.root / 'actual-profiles', target_is_directory=True)
        self.failure(lambda: StateSnapshot.capture(self.root))

    def test_duplicate_private_json_keys_are_rejected(self):
        for bad in ('{"PrivateKey":"wrong", "PrivateKey":"' + SECRET + '",'
                    '"ManagementURL":{"Scheme":"http","Host":"x"}}',
                    '{"PrivateKey":"' + SECRET + '","ManagementURL":{"Scheme":"ftp",'
                    '"Scheme":"http","Host":"x"}}',
                    '{"PrivateKey":"' + SECRET + '","ManagementURL":{"Scheme":"http",'
                    '"Host":"bad","Host":"x"}}'):
            (self.root / 'default.json').write_text(bad)
            self.failure(lambda: StateSnapshot.capture(self.root))

    def test_state_root_and_ancestor_symlinks_are_rejected(self):
        link = self.root.parent / (self.root.name + '-link')
        link.symlink_to(self.root, target_is_directory=True)
        self.addCleanup(link.unlink)
        self.failure(lambda: StateSnapshot.capture(link))
        ancestor = self.root / 'ancestor'
        ancestor.mkdir()
        (ancestor / 'state').mkdir()
        (ancestor / 'state' / 'default.json').write_text(json.dumps(self.config))
        link2 = self.root / 'ancestor-link'
        link2.symlink_to(ancestor, target_is_directory=True)
        self.failure(lambda: StateSnapshot.capture(link2 / 'state'))

    def test_state_errors_have_no_private_exception_context(self):
        self.config.pop('PrivateKey')
        self.save()
        with self.assertRaises(GuestFailure) as caught:
            StateSnapshot.capture(self.root)
        self.assertIsNone(caught.exception.__context__)

    def test_private_checkpoint_survives_new_process_and_migration(self):
        checkpoint = self.root / 'checkpoint'
        snapshot = StateSnapshot.capture(self.root)
        snapshot.save(checkpoint)
        self.assertEqual(checkpoint.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(SECRET, checkpoint.read_text())
        subprocess.run([sys.executable, '-c',
                        'from pathlib import Path; from guest_checks import StateSnapshot; '
                        'StateSnapshot.load(Path(__import__("sys").argv[1])).verify('
                        'Path(__import__("sys").argv[2]), migrated=False)',
                        str(checkpoint), str(self.root)], check=True)
        (self.root / 'profiles.v1').mkdir()
        loaded = StateSnapshot.load(checkpoint)
        loaded.verify(self.root, migrated=True)
        loaded.save(checkpoint)
        replaced = self.root / 'profiles.old'
        (self.root / 'profiles.v1').rename(replaced)
        (self.root / 'profiles.v1').mkdir()
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=True))

    def test_checkpoint_rejects_malformed_duplicate_symlink_and_tamper(self):
        checkpoint = self.root / 'checkpoint'
        StateSnapshot.capture(self.root).save(checkpoint)
        valid = checkpoint.read_text()
        for bad in (valid + valid, valid.replace('v1', 'v2', 1),
                    valid.replace('absent', 'nonsense', 1), valid.replace('a', 'Z', 1),
                    valid + SECRET):
            with self.subTest(bad=bad):
                checkpoint.write_text(bad)
                self.failure(lambda: StateSnapshot.load(checkpoint))
        checkpoint.write_text(valid)
        digest = valid.splitlines()[1].split(' ')[0]
        changed = ('0' if digest[0] != '0' else '1') + digest[1:]
        checkpoint.write_text(valid.replace(digest, changed, 1))
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=False))
        checkpoint.write_text(valid)
        checkpoint.chmod(0o644)
        self.failure(lambda: StateSnapshot.load(checkpoint))
        checkpoint.chmod(0o600)
        original = self.root / 'original'
        checkpoint.rename(original)
        checkpoint.symlink_to(original)
        self.failure(lambda: StateSnapshot.load(checkpoint))
        self.failure(lambda: StateSnapshot.capture(self.root).save(checkpoint))

    def test_checkpoint_parent_symlink_and_existing_profile_inode(self):
        profiles = self.root / 'profiles.v1'
        profiles.mkdir()
        checkpoint = self.root / 'checkpoint'
        StateSnapshot.capture(self.root).save(checkpoint)
        StateSnapshot.load(checkpoint).verify(self.root, migrated=True)
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        self.failure(lambda: StateSnapshot.load(alias / 'checkpoint'))
        self.failure(lambda: StateSnapshot.capture(self.root).save(alias / 'checkpoint'))
        profiles.rename(self.root / 'old-profiles')
        profiles.mkdir()
        self.failure(lambda: StateSnapshot.load(checkpoint).verify(self.root, migrated=True))


if __name__ == '__main__':
    unittest.main()
