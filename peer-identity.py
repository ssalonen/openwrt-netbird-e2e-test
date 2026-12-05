#!/usr/bin/env python3
"""Compare a disposable guest's stable peer ID via the fixture's authenticated API."""
import json
import re
import sys
import urllib.request
from pathlib import Path


def peer_id(url, pat, ip):
    if not re.fullmatch(r'http://[0-9.]+', url) or not re.fullmatch(r'100\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', ip):
        raise ValueError('invalid fixture URL or overlay IP')
    request = urllib.request.Request(url + '/api/peers', headers={
        'Authorization': 'Token ' + pat.strip(), 'Accept': 'application/json'})
    with urllib.request.urlopen(request, timeout=15) as response:
        peers = json.load(response)
    if not isinstance(peers, list):
        raise ValueError('unexpected fixture peer list')
    ids = [peer.get('id') for peer in peers if isinstance(peer, dict) and
           isinstance(peer.get('ip'), str) and peer['ip'].split('/')[0] == ip]
    if len(ids) != 1 or not isinstance(ids[0], str) or not ids[0]:
        raise ValueError('guest peer ID missing or ambiguous')
    return ids[0]


def main():
    url, pat_path, ip, baseline_path, phase = sys.argv[1:]
    identity = peer_id(url, Path(pat_path).read_text(), ip)
    baseline = Path(baseline_path)
    if phase == 'baseline':
        if baseline.exists():
            raise ValueError('baseline peer ID already captured')
        baseline.write_text(identity)
        baseline.chmod(0o600)
    elif phase == 'compare':
        if baseline.read_text() != identity:
            raise ValueError('guest peer identity changed after upgrade')
    else:
        raise ValueError('invalid peer identity phase')
    print('Fixture peer identity verified (ID not printed)')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError) as error:
        sys.exit(str(error))
