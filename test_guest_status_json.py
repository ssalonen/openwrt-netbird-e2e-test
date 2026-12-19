"""Synthetic JSON shaped by NetBird v0.82/v0.84 client/status/status_test.go.

Not captured guest output. Public reference:
https://github.com/netbirdio/netbird/blob/v0.82.0/client/status/status_test.go
https://github.com/netbirdio/netbird/blob/v0.84.0/client/status/status_test.go
"""
import json
import unittest

from guest_checks import GuestFailure
from guest_status_json import (ControlSubcategory, JSONRejection, StatusSchemaFailure,
                               decode_status_json, decode_readiness_json, peer_state)


def test_source_category_allowlist_matches_host_excerpt():
    import importlib.util
    from pathlib import Path
    from host_scenario import _json_categories
    spec = importlib.util.spec_from_file_location('guest_failure', Path(__file__).with_name('guest-failure.py'))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    expected = {'E2E-JSON-CATEGORY: ' + item.value for item in JSONRejection}
    assert module.JSON_CATEGORIES == expected
    assert _json_categories() == {item.encode('ascii') for item in expected}
    subtypes = {'E2E-CONTROL-SUBCATEGORY: ' + item.value for item in ControlSubcategory}
    from host_scenario import _control_subcategories
    assert module.CONTROL_SUBCATEGORIES == subtypes
    assert _control_subcategories() == {item.encode('ascii') for item in subtypes}
    assert {item.value for item in ControlSubcategory} == {
        'daemon-state-idle', 'daemon-state-connecting', 'daemon-state-needs-login',
        'daemon-state-login-failed', 'daemon-state-session-expired',
        'daemon-state-unknown', 'daemon-state-shape', 'link-not-connected', 'link-shape'}


def peer(ip='100.90.0.2', state='Connected', transport='P2P', key='PeerKey', fqdn='peer.example.com'):
    return {'fqdn': fqdn, 'netbirdIp': ip, 'publicKey': key,
            'status': state, 'connectionType': transport,
            'lastStatusUpdate': '2001-01-01T01:01:01Z',
            'iceCandidateType': {'local': '', 'remote': ''},
            'iceCandidateEndpoint': {'local': '', 'remote': ''},
            'relayAddress': '', 'lastWireguardHandshake': '2001-01-01T01:01:02Z',
            'transferReceived': 200, 'transferSent': 100, 'latency': 10000000,
            'quantumResistance': False, 'networks': None}


def overview(version='0.82.0', entries=None):
    if entries is None:
        entries = [peer()]
    result = {'peers': {'total': len(entries),
                        'connected': sum(p['status'] == 'Connected' for p in entries),
                        'details': entries},
              'cliVersion': version, 'daemonVersion': '0.84.0',
              'daemonStatus': 'Connected',
              'management': {'url': 'management.example:443', 'connected': True, 'error': ''},
              'signal': {'url': 'signal.example:443', 'connected': True, 'error': ''},
              'netbirdIp': '100.90.0.1/16',
              'relays': {'total': 0, 'available': 0, 'details': None},
              'sshServer': {'enabled': False, 'sessions': []}}
    if version == '0.84.0':
        result['vncServer'] = {'enabled': False, 'sessions': []}
    return result


def encode(value):
    return json.dumps(value, separators=(',', ':')).encode('utf-8')


class JSONStatusEvidenceTests(unittest.TestCase):
    def test_readiness_accepts_only_fully_validated_false_links(self):
        for link in ('management', 'signal'):
            data = overview(); data[link]['connected'] = False
            data['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
            evidence = decode_readiness_json(encode(data))
            self.assertIs(getattr(evidence, link + '_connected'), False)
            self.assertEqual(len(evidence.peers), 1)
            with self.assertRaises(StatusSchemaFailure):
                decode_status_json(encode(data))
            for bad in ('invalid peer', 'duplicate peer'):
                corrupt = json.loads(encode(data))
                # The first peer remains valid; all later peers must be checked.
                other = peer('100.90.0.3', key='OtherKey', fqdn='other.example.com')
                if bad == 'invalid peer':
                    other['connectionType'] = 'bogus'
                else:
                    corrupt['peers']['details'].append(other.copy())
                corrupt['peers']['details'].append(other)
                corrupt['peers']['total'] = len(corrupt['peers']['details'])
                corrupt['peers']['connected'] = corrupt['peers']['total']
                with self.assertRaises(StatusSchemaFailure) as caught:
                    decode_readiness_json(encode(corrupt))
                self.assertIs(caught.exception.json_rejection, JSONRejection.PEER_FIELD_OR_STATE)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn('SYNTHETIC_SECRET', repr(caught.exception.__dict__))

    def test_readiness_rejects_nonapproved_daemon_and_malformed_links(self):
        for value in ('Idle', 'NeedsLogin', 'LoginFailed', 'SessionExpired', 'unknown', None):
            data = overview(); data['management']['connected'] = False
            data['daemonStatus'] = value
            with self.assertRaises(StatusSchemaFailure):
                decode_readiness_json(encode(data))
        data = overview(); data['signal']['connected'] = 0
        with self.assertRaises(StatusSchemaFailure):
            decode_readiness_json(encode(data))

    def test_connecting_readiness_validates_entire_document_and_empty_ip_witness(self):
        for version in ('0.82.0', '0.84.0'):
            for ip in ('100.90.0.1/16', ''):
                data = overview(version, [peer(), peer('100.90.0.3', key='OtherKey', fqdn='other.example')])
                data['daemonStatus'] = 'Connecting'
                data['netbirdIp'] = ip
                data['management']['connected'] = False
                data['private'] = 'SYNTHETIC_SECRET_DO_NOT_LOG'
                evidence = decode_readiness_json(encode(data))
                self.assertEqual(evidence.daemon_status, 'Connecting')
                self.assertEqual(evidence.own_ip, '100.90.0.1' if ip else '')
                self.assertEqual(len(evidence.peers), 2)
                with self.assertRaises(StatusSchemaFailure):
                    decode_status_json(encode(data))
                data['peers']['details'][1]['connectionType'] = 'invalid'
                with self.assertRaises(StatusSchemaFailure) as caught:
                    decode_readiness_json(encode(data))
                self.assertIs(caught.exception.json_rejection, JSONRejection.PEER_FIELD_OR_STATE)
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn('SYNTHETIC_SECRET', repr(caught.exception.__dict__))

    def test_empty_ip_only_connecting_with_full_ssh_witness(self):
        for state in ('Connecting', 'Connected', 'Idle'):
            for witness in ('missing', None, {}, {'enabled': False, 'sessions': None},
                            {'enabled': 0, 'sessions': []}, {'enabled': True, 'sessions': {}},
                            {'enabled': False, 'sessions': []}):
                data = overview(); data['netbirdIp'] = ''; data['daemonStatus'] = state
                if witness == 'missing': del data['sshServer']
                else: data['sshServer'] = witness
                if state == 'Connecting' and type(witness) is dict and type(witness.get('enabled')) is bool and witness == {'enabled': False, 'sessions': []}:
                    self.assertEqual(decode_readiness_json(encode(data)).own_ip, '')
                else:
                    with self.assertRaises(StatusSchemaFailure) as caught:
                        decode_readiness_json(encode(data))
                    self.assertIn(caught.exception.json_rejection,
                                  (JSONRejection.ROOT_IP, JSONRejection.CONTROL_FIELD_OR_STATE))
        for bad in (None, 'private-setup-key', '100.90.0.1/33', '100.999.0.1'):
            data = overview(); data['daemonStatus'] = 'Connecting'; data['netbirdIp'] = bad
            with self.assertRaises(StatusSchemaFailure) as caught:
                decode_readiness_json(encode(data))
            self.assertIs(caught.exception.json_rejection, JSONRejection.ROOT_IP)
        data = overview(); data['daemonStatus'] = 'Connecting'; del data['netbirdIp']
        with self.assertRaises(StatusSchemaFailure) as caught:
            decode_readiness_json(encode(data))
        self.assertIs(caught.exception.json_rejection, JSONRejection.ROOT_IP)

    def test_control_subcategories_preserve_rejection_without_private_values(self):
        secret = 'SYNTHETIC_SECRET_DO_NOT_LOG'
        cases = []
        daemon_cases = (('Idle', ControlSubcategory.DAEMON_STATE_IDLE),
                        ('Connecting', ControlSubcategory.DAEMON_STATE_CONNECTING),
                        ('NeedsLogin', ControlSubcategory.DAEMON_STATE_NEEDS_LOGIN),
                        ('LoginFailed', ControlSubcategory.DAEMON_STATE_LOGIN_FAILED),
                        ('SessionExpired', ControlSubcategory.DAEMON_STATE_SESSION_EXPIRED),
                        *((value, ControlSubcategory.DAEMON_STATE_UNKNOWN)
                          for value in (secret, 'Disconnected', 'connected', 'IDLE', 'Idle ')),
                        *((value, ControlSubcategory.DAEMON_STATE_SHAPE)
                          for value in (7, False, [], {}, None)))
        for value, subtype in daemon_cases:
            data = overview(); data['daemonStatus'] = value; data['private'] = secret
            cases.append((data, subtype))
        data = overview(); del data['daemonStatus']; data['private'] = secret
        cases.append((data, ControlSubcategory.DAEMON_STATE_SHAPE))
        for link in ('management', 'signal'):
            for value, subtype in ((False, ControlSubcategory.LINK_NOT_CONNECTED),
                                   (secret, ControlSubcategory.LINK_SHAPE),
                                   (None, ControlSubcategory.LINK_SHAPE)):
                data = overview(); data[link]['connected'] = value; data['private'] = secret
                cases.append((data, subtype))
            for value in (None, secret, [], {'connected': 1}):
                data = overview(); data[link] = value; data['private'] = secret
                cases.append((data, ControlSubcategory.LINK_SHAPE))
        for data, subtype in cases:
            with self.subTest(subtype=subtype, field=data.get('daemonStatus')):
                with self.assertRaises(StatusSchemaFailure) as caught:
                    decode_status_json(encode(data))
                error = caught.exception
                self.assertIs(error.json_rejection, JSONRejection.CONTROL_FIELD_OR_STATE)
                self.assertIs(error.control_subcategory, subtype)
                self.assertEqual(str(error), 'status-transport-invalid')
                self.assertIsNone(error.__context__)
                self.assertNotIn(secret, repr(error) + repr(error.__dict__))
                self.assertIsNone(error.__cause__)

    def test_envelope_duplicate_keys_and_bounds_have_no_control_subcategory(self):
        for raw in (b'{"daemonStatus":"Connected","daemonStatus":"Connecting"}',
                    b'{' + b'"private":"SYNTHETIC_SECRET_DO_NOT_LOG",' +
                    b'"padding":"' + b'x' * (256 * 1024) + b'"}'):
            with self.assertRaises(StatusSchemaFailure) as caught:
                decode_status_json(raw)
            self.assertIs(caught.exception.json_rejection, JSONRejection.ENVELOPE_OR_BOUNDS)
            self.assertIsNone(caught.exception.control_subcategory)

    def test_closed_rejection_locations_preserve_fail_closed_projection(self):
        cases = []
        cases.append((b'{"private":"SYNTHETIC_SECRET_DO_NOT_LOG",', JSONRejection.ENVELOPE_OR_BOUNDS))
        data = overview(); data['cliVersion'] = 'development'
        cases.append((encode(data), JSONRejection.VERSION_FIELD))
        data = overview(); data['netbirdIp'] = ''
        cases.append((encode(data), JSONRejection.ROOT_IP))
        for field, value in (('management', False), ('signal', False)):
            data = overview(); data[field]['connected'] = value
            cases.append((encode(data), JSONRejection.CONTROL_FIELD_OR_STATE))
        data = overview(); data['daemonStatus'] = 'Connecting'
        cases.append((encode(data), JSONRejection.CONTROL_FIELD_OR_STATE))
        data = overview(); data['peers']['details'][0]['connectionType'] = 'bad'
        cases.append((encode(data), JSONRejection.PEER_FIELD_OR_STATE))
        for raw, category in cases:
            with self.subTest(category=category, raw=raw[:12]):
                with self.assertRaises(StatusSchemaFailure) as caught:
                    decode_status_json(raw)
                error = caught.exception
                self.assertEqual(error.code, 'status-transport-invalid')
                self.assertIs(error.json_rejection, category)
                self.assertEqual(str(error), 'status-transport-invalid')
                self.assertIsNone(error.__context__)
                self.assertIsNone(error.__cause__)
                self.assertNotIn('SYNTHETIC_SECRET', repr(error))

    def assert_rejected(self, raw):
        try:
            decode_status_json(raw)
        except GuestFailure as exc:
            self.assertEqual(exc.code, 'status-transport-invalid')
            self.assertEqual(str(exc), 'status-transport-invalid')
            self.assertIsNone(exc.__context__)
            self.assertIsNone(exc.__cause__)
            self.assertNotIn('private-setup-key', repr(exc))
        else:
            self.fail('accepted invalid status')

    def test_both_pinned_versions_keep_independent_versions_and_normalize_root_cidr(self):
        for version in ('0.82.0', '0.84.0'):
            with self.subTest(version=version):
                evidence = decode_status_json(encode(overview(version)))
                self.assertEqual((evidence.cli_version, evidence.daemon_version,
                                  evidence.own_ip, evidence.daemon_status),
                                 (version, '0.84.0', '100.90.0.1', 'Connected'))
                self.assertEqual((evidence.management_connected, evidence.signal_connected), (True, True))
                self.assertEqual(peer_state(evidence, '100.90.0.2'), 'P2P')
                self.assertEqual(peer_state(evidence, '100.90.0.3'), None)
                self.assertEqual(len(evidence.peers), 1)
                with self.assertRaises((AttributeError, TypeError)):
                    setattr(evidence, 'own_ip', '100.90.0.9')

    def test_bare_root_ip_and_target_relays_not_other_peers(self):
        data = overview('0.84.0', [peer(transport='Relayed'), peer('100.90.0.3', key='OtherKey', fqdn='other.example.com')])
        data['netbirdIp'] = '100.90.0.1'
        result = decode_status_json(encode(data))
        self.assertEqual(result.own_ip, '100.90.0.1')
        self.assertEqual(peer_state(result, '100.90.0.2'), 'Relayed')
        self.assertEqual(peer_state(result, '100.90.0.3'), 'P2P')

    def test_target_idle_and_connecting_non_target_with_empty_identifiers(self):
        data = overview(entries=[peer(state='Idle', transport='-', key='', fqdn=''),
                                 peer('100.90.0.3', state='Connecting', transport='-', key='', fqdn='')])
        evidence = decode_status_json(encode(data))
        self.assertEqual(peer_state(evidence, '100.90.0.2'), 'Idle')
        self.assertIsNone(peer_state(evidence, '100.90.0.4'))
        self.assertIsNone(peer_state(evidence, '100.90.0.3'))

    def test_zero_peers_null_or_empty_details_are_valid_but_target_absent(self):
        for details in (None, []):
            data = overview(entries=[])
            data['peers']['details'] = details
            evidence = decode_status_json(encode(data))
            self.assertEqual(evidence.peers, ())
            self.assertIsNone(peer_state(evidence, '100.90.0.2'))

    def test_reduced_overview_or_missing_controls_cannot_be_zero_peer_proof(self):
        for path in ('peers', 'management', 'signal', 'netbirdIp'):
            with self.subTest(path=path):
                data = overview(entries=[])
                del data[path]
                self.assert_rejected(encode(data))
        data = overview(entries=[])
        del data['peers']['details']
        self.assert_rejected(encode(data))

    def test_control_and_daemon_state_require_literal_connected(self):
        for field in ('management', 'signal'):
            for value in (False, 1, 'true', None):
                data = overview()
                data[field]['connected'] = value
                self.assert_rejected(encode(data))
        for state in ('NeedsLogin', 'LoginFailed', 'SessionExpired', 'Connecting', 1, True, None):
            data = overview()
            data['daemonStatus'] = state
            self.assert_rejected(encode(data))

    def test_version_ip_and_structural_wrong_types(self):
        for field, value in (('cliVersion', True), ('daemonVersion', 'development'),
                             ('netbirdIp', '100.90.0.1/33'), ('netbirdIp', '100.999.0.1'),
                             ('netbirdIp', '100.090.0.1'), ('netbirdIp', 10),
                             ('peers', []), ('signal', True)):
            data = overview()
            data[field] = value
            self.assert_rejected(encode(data))
        for field, value in (('total', True), ('connected', False), ('total', -1),
                             ('connected', 2), ('total', 2), ('details', {}), ('details', None)):
            data = overview()
            data['peers'][field] = value
            self.assert_rejected(encode(data))

    def test_every_peer_is_validated_including_non_target(self):
        for field, value in (('netbirdIp', '100.90.0.3/16'), ('netbirdIp', '100.90.0.999'),
                             ('netbirdIp', False), ('status', 'Unknown'), ('status', True),
                             ('connectionType', 'Direct'), ('connectionType', 1),
                             ('publicKey', 1), ('fqdn', []), ('networks', {}),
                             ('transferReceived', True), ('iceCandidateType', [])):
            with self.subTest(field=field, value=value):
                data = overview(entries=[peer(), peer('100.90.0.3', key='OtherKey', fqdn='other.example.com')])
                data['peers']['details'][1][field] = value
                self.assert_rejected(encode(data))
        for missing in ('netbirdIp', 'status', 'connectionType'):
            data = overview()
            del data['peers']['details'][0][missing]
            self.assert_rejected(encode(data))

    def test_impossible_pairs_and_aggregate_counts(self):
        for state, transport in (('Connected', '-'), ('Idle', 'P2P'), ('Connecting', 'Relayed'),
                                 ('Disconnected', '-')):
            data = overview(entries=[peer(state=state, transport=transport)])
            self.assert_rejected(encode(data))
        data = overview()
        data['peers']['connected'] = 0
        self.assert_rejected(encode(data))
        data = overview(entries=[])
        data['peers']['details'] = None
        data['peers']['connected'] = 1
        self.assert_rejected(encode(data))

    def test_duplicate_address_or_populated_identity_even_when_other_peer(self):
        for other in (peer(state='Idle', transport='-'),
                      peer('100.90.0.3', key='PeerKey', fqdn='different.example.com'),
                      peer('100.90.0.3', key='OtherKey', fqdn='peer.example.com')):
            self.assert_rejected(encode(overview(entries=[peer(), other])))

    def test_peer_state_rejects_bad_target_without_echo(self):
        evidence = decode_status_json(encode(overview()))
        for target in ('100.90.0.2/16', '100.90.0.999', 'private-setup-key', None, True):
            try:
                peer_state(evidence, target)  # type: ignore[arg-type]
            except GuestFailure as exc:
                self.assertEqual(exc.code, 'status-transport-invalid')
                self.assertIsNone(exc.__context__)
            else:
                self.fail('accepted malformed target')

    def test_json_duplicate_nonstandard_trailing_utf8_and_bad_root(self):
        valid = encode(overview())
        for raw in (b'{"peers":{},"peers":{}}',
                    valid.replace(b'"connected":true', b'"connected":true,"connected":true', 1),
                    valid + b'{}', valid + b'private-setup-key', b'{"secret":NaN}',
                    b'{"secret":Infinity}', b'[]', b'null', b'\xff' + valid,
                    b'{"secret":"private-setup-key"', b''):
            with self.subTest(raw=raw[:12]):
                self.assert_rejected(raw)

    def test_bounded_input_strings_keys_collections_peers_and_depth(self):
        data = overview()
        data['private-setup-key'] = 'x' * 8193
        self.assert_rejected(encode(data))
        data = overview()
        data['x' * 257] = 1
        self.assert_rejected(encode(data))
        data = overview()
        data['x'] = list(range(257))
        self.assert_rejected(encode(data))
        data = overview()
        data['x'] = {'key' + str(i): i for i in range(129)}
        self.assert_rejected(encode(data))
        data = overview()
        data['x'] = [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]
        self.assert_rejected(encode(data))
        data = overview(entries=[peer('100.90.0.' + str(i), key='Key' + str(i), fqdn='p' + str(i) + '.example')
                                 for i in range(1, 66)])
        self.assert_rejected(encode(data))
        self.assert_rejected(b' ' * (256 * 1024 + 1))

    def test_maximum_container_depth_accepts_leaf_at_next_level(self):
        data = overview()
        nested = 7
        for _ in range(31):
            nested = [nested]
        data['extension'] = nested  # root=1, innermost array=32, scalar=33
        self.assertEqual(peer_state(decode_status_json(encode(data)), '100.90.0.2'), 'P2P')
        data['extension'] = [nested]  # innermost array=33: reject
        self.assert_rejected(encode(data))

    def test_exact_limits_accept_and_next_increment_reject(self):
        data = overview(entries=[peer('100.90.0.' + str(i), key='Key' + str(i),
                                      fqdn='peer' + str(i) + '.example') for i in range(1, 65)])
        data.update({'extension' + str(i): None for i in range(128 - len(data))})
        data['extension0'] = list(range(256))
        data['k' * 256] = data.pop('extension1')
        raw = encode(data)
        self.assertEqual(len(decode_status_json(raw).peers), 64)
        self.assertEqual(len(decode_status_json(raw + b' ' * (256 * 1024 - len(raw))).peers), 64)
        self.assert_rejected(raw + b' ' * (256 * 1024 + 1 - len(raw)))
        data['oneMoreKey'] = None
        self.assert_rejected(encode(data))

    def test_unpaired_surrogates_and_utf16_are_not_valid_utf8_status(self):
        valid = encode(overview())
        self.assert_rejected(valid.replace(b'"PeerKey"', b'"\\ud800"'))
        self.assert_rejected(valid.decode('utf-8').encode('utf-16'))

    def test_limits_at_boundary_and_unknown_bounded_nonproof_field(self):
        data = overview('0.84.0')
        data['vncServer']['sessions'] = []
        data['otherNonProof'] = {'text': 'private-setup-key'}
        data['comment'] = 'x' * 8192
        self.assertEqual(peer_state(decode_status_json(encode(data)), '100.90.0.2'), 'P2P')
        data['otherNonProof'] = [0] * 256
        self.assertEqual(peer_state(decode_status_json(encode(data)), '100.90.0.2'), 'P2P')
        data['otherNonProof'].append(0)
        self.assert_rejected(encode(data))


if __name__ == '__main__':
    unittest.main()
