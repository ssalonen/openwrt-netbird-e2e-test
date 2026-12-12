"""Behavioral contract for fresh, target-specific overlay nonce proofs."""
import unittest

from guest_checks import GuestFailure
from guest_proof import Transport, prove_nonce


SECRET = 'SYNTHETIC_SECRET_DO_NOT_LOG'
PEER = '100.99.1.3'
NONCE = 'fresh-proof-nonce-7'
PATH = '/proof/fresh-7'
WARMUP = '/warmup-nonce'


def status(target='P2P', other='Relayed', peer_ip=PEER):
    return ('Peers detail:\n other.example.invalid:\n  NetBird IP: 100.99.1.4\n'
            '  Status: Connected -- detail --\n  Connection type: ' + other + '\n'
            ' reference.example.invalid:\n  NetBird IP: ' + peer_ip + '/16\n'
            '  Status: Connected -- detail --\n  Connection type: ' + target + '\n'
            'OS: linux/amd64\nManagement: Connected\nSignal: Connected\n')


class Runner:
    """External guest I/O boundary: record the actual ordering and path."""
    def __init__(self, statuses, payload=NONCE, warmup=SECRET):
        self.statuses = iter(statuses)
        self.payload = payload
        self.warmup = warmup
        self.events = []

    def status(self):
        self.events.append('status')
        return next(self.statuses)

    def fetch(self, path):
        self.events.append(('fetch', path))
        return self.warmup if path == WARMUP else self.payload

    def sleep(self, seconds):
        self.events.append(('sleep', seconds))


class ProofTests(unittest.TestCase):
    def prove(self, runner, transport=Transport.P2P, **kwargs):
        return prove_nonce(runner, peer_ip=PEER, path=PATH, expected=NONCE,
                           transport=transport, **kwargs)

    def failure(self, action, code):
        with self.assertRaises(GuestFailure) as caught:
            action()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(SECRET, str(caught.exception))

    def test_idle_warmup_is_discarded_before_fresh_p2p_proof(self):
        runner = Runner([status('Idle'), status('P2P'), status('P2P')])
        self.prove(runner)
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_idle_warmup_is_discarded_before_fresh_relay_proof(self):
        runner = Runner([status('Idle'), status('Relayed'), status('Relayed')],
                        warmup=NONCE)
        self.prove(runner, Transport.Relayed)
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_warmup_cannot_stand_in_for_missing_proof(self):
        runner = Runner([status('Idle'), status(), status()], payload='', warmup=NONCE)
        self.failure(lambda: self.prove(runner), 'payload-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', WARMUP), 'status',
                                         ('fetch', PATH), 'status'])

    def test_wrong_peer_never_receives_proof_request(self):
        runner = Runner([status(peer_ip='100.99.1.5')] * 3)
        self.failure(lambda: self.prove(runner, attempts=3), 'status-transport-invalid')
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_wrong_transport_before_fetch_never_receives_proof_request(self):
        runner = Runner([status('Relayed')] * 3)
        self.failure(lambda: self.prove(runner, attempts=3), 'status-transport-invalid')
        self.assertNotIn(('fetch', PATH), runner.events)
        self.assertEqual(runner.events.count('status'), 3)

    def test_wrong_transport_after_fetch_cannot_be_attributed_to_p2p(self):
        runner = Runner([status('P2P'), status('Relayed')])
        self.failure(lambda: self.prove(runner), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_wrong_transport_after_fetch_cannot_be_attributed_to_relay(self):
        runner = Runner([status('Relayed'), status('P2P')])
        self.failure(lambda: self.prove(runner, Transport.Relayed), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_idle_after_proof_fetch_fails_instead_of_warming_up(self):
        runner = Runner([status('P2P'), status('Idle')])
        self.failure(lambda: self.prove(runner), 'status-transport-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_payload_mismatch_fails_without_exposing_response(self):
        runner = Runner([status(), status()], payload=SECRET)
        self.failure(lambda: self.prove(runner), 'payload-invalid')
        self.assertEqual(runner.events, ['status', ('fetch', PATH), 'status'])

    def test_proof_path_and_expected_payload_must_be_distinct_from_warmup(self):
        for path, expected in ((WARMUP, NONCE), (PATH, ''), ('', NONCE)):
            with self.subTest(path=path, expected=expected):
                runner = Runner([])
                self.failure(lambda: prove_nonce(runner, peer_ip=PEER, path=path,
                                                 expected=expected, transport=Transport.P2P),
                             'payload-invalid')
                self.assertEqual(runner.events, [])

    def test_attempts_bound_idle_warmup_and_status_checks(self):
        runner = Runner([status('Idle')] * 5)
        self.failure(lambda: self.prove(runner, attempts=2), 'status-transport-invalid')
        self.assertEqual(runner.events.count('status'), 2)
        self.assertEqual(runner.events.count(('fetch', WARMUP)), 1)
        self.assertNotIn(('fetch', PATH), runner.events)

    def test_transient_wrong_transport_can_settle_before_proof(self):
        runner = Runner([status('Relayed'), status('P2P'), status('P2P')])
        self.prove(runner, attempts=2)
        self.assertEqual(runner.events, ['status', ('sleep', 1), 'status',
                                         ('fetch', PATH), 'status'])

    def test_external_output_and_errors_never_escape_exception(self):
        class BrokenRunner(Runner):
            def fetch(self, path):
                raise RuntimeError(SECRET)
        runner = BrokenRunner([status()])
        self.failure(lambda: self.prove(runner), 'payload-invalid')

    def test_zero_attempts_fail_closed_without_io(self):
        runner = Runner([])
        self.failure(lambda: self.prove(runner, attempts=0), 'status-transport-invalid')
        self.assertEqual(runner.events, [])


if __name__ == '__main__':
    unittest.main()
