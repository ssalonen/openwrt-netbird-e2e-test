"""Authenticated peer identity lookup on the active Python helper."""
import importlib.util
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

SCRIPT = Path(__file__).with_name('peer-identity.py')
SPEC = importlib.util.spec_from_file_location('peer_identity', SCRIPT)
assert SPEC is not None and SPEC.loader is not None
identity = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(identity)
URL = 'http://192.0.2.1'
IP = '100.99.1.2'
SECRET = 'SYNTHETIC_PEER_ID_DO_NOT_PRINT'


def lookup(peers):
    with patch.object(identity.urllib.request, 'urlopen',
                      return_value=io.BytesIO(json.dumps(peers).encode())) as opener:
        output = io.StringIO()
        with redirect_stdout(output):
            value = identity.peer_id(URL, ' synthetic-token\n', IP)
        request = opener.call_args.args[0]
        assert request.full_url == URL + '/api/peers'
        assert request.get_header('Authorization') == 'Token synthetic-token'
        assert request.get_header('Accept') == 'application/json'
        assert output.getvalue() == ''
        return value


def test_authenticated_lookup_selects_only_matching_overlay_peer():
    assert lookup([{'ip': IP + '/16', 'id': SECRET},
                   {'ip': '100.99.1.4', 'id': 'other'}]) == SECRET


class AuthenticatedLookupNegatives(TestCase):
    def test_rejects_missing_duplicate_empty_and_non_string_matching_ids(self):
        cases = (
            ('missing', []),
            ('duplicate', [{'ip': IP, 'id': 'first'}, {'ip': IP + '/16', 'id': 'second'}]),
            ('nonmatching-invalid-ip', [{'ip': None, 'id': 'first'}]),
            ('empty', [{'ip': IP, 'id': ''}]),
            ('null', [{'ip': IP, 'id': None}]),
            ('absent-id', [{'ip': IP}]),
            ('numeric', [{'ip': IP, 'id': 42}]),
            ('boolean', [{'ip': IP, 'id': True}]),
            ('object', [{'ip': IP, 'id': {'private': SECRET}}]),
            ('wrong-root', {'ip': IP, 'id': SECRET}),
        )
        for name, peers in cases:
            with self.subTest(case=name):
                with patch.object(identity.urllib.request, 'urlopen',
                                  return_value=io.BytesIO(json.dumps(peers).encode())) as opener:
                    output = io.StringIO()
                    with redirect_stdout(output), self.assertRaises(ValueError):
                        identity.peer_id(URL, 'synthetic-token', IP)
                    self.assertEqual(opener.call_args.args[0].get_header('Authorization'),
                                     'Token synthetic-token')
                    self.assertEqual(output.getvalue(), '')


def test_invalid_url_or_overlay_ip_rejected_before_network():
    for url, ip in (
        ('https://192.0.2.1', IP), ('http://192.0.2.1:8080', IP),
        ('http://192.0.2.1/path', IP), (URL, '192.0.2.1'), (URL, '100.99.1.2/16'),
    ):
        with patch.object(identity.urllib.request, 'urlopen') as opener:
            with TestCase().assertRaisesRegex(ValueError, 'invalid fixture URL or overlay IP'):
                identity.peer_id(url, 'synthetic-token', ip)
            opener.assert_not_called()


def test_identity_cli_does_not_print_private_id(tmp_path):
    pat = tmp_path / 'pat'
    pat.write_text(' synthetic-token\n')
    baseline = tmp_path / 'baseline-peer-id'
    with patch.object(identity.urllib.request, 'urlopen',
                      return_value=io.BytesIO(json.dumps([{'ip': IP, 'id': SECRET}]).encode())), \
         patch.object(identity.sys, 'argv', [str(SCRIPT), URL, str(pat), IP, str(baseline), 'baseline']):
        output = io.StringIO()
        with redirect_stdout(output):
            identity.main()
    assert baseline.read_text() == SECRET
    assert baseline.stat().st_mode & 0o777 == 0o600
    assert output.getvalue() == 'Fixture peer identity verified (ID not printed)\n'
    assert SECRET not in output.getvalue()
