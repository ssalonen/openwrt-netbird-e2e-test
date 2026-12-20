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


def test_authenticated_lookup_rejects_missing_duplicate_or_empty_id():
    cases = (
        [], [{'ip': IP, 'id': 'first'}, {'ip': IP + '/16', 'id': 'second'}],
        [{'ip': None, 'id': 'first'}], [{'ip': IP, 'id': ''}],
        [{'ip': IP, 'id': None}], [{'ip': IP}], {'ip': IP, 'id': SECRET},
    )
    for peers in cases:
        with patch.object(identity.urllib.request, 'urlopen',
                          return_value=io.BytesIO(json.dumps(peers).encode())) as opener:
            output = io.StringIO()
            with redirect_stdout(output), TestCase().assertRaises(ValueError):
                identity.peer_id(URL, 'synthetic-token', IP)
            assert opener.call_args.args[0].get_header('Authorization') == 'Token synthetic-token', peers
            assert output.getvalue() == '', peers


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
