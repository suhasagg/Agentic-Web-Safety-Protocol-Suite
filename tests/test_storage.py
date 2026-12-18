from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from awsp.cli import verify_history
from awsp.errors import IntegrityError
from awsp.models import Inspect
from awsp.protocols import accountability
from awsp.wire import encode
from examples.environment import uid
from .support import ProtocolCase


class Atomicity(ProtocolCase):
    def race(self, cmds):
        processes = [self.worker() for _ in range(4)]
        def act(item):
            i, body = item
            response = processes[i % 4].process(self.s.signed("edge", body))
            return response.body.record.event.code
        with ThreadPoolExecutor(max_workers=8) as pool:
            return list(pool.map(act, enumerate(cmds)))

    def test_concurrent_budget(self):
        self.authorize()
        codes = self.race([self.s.execute(self.s.proposal(amount=100000)) for _ in range(15)])
        self.assertEqual(codes.count("ok"), 5)
        self.assertEqual(codes.count("budget_exceeded"), 10)
        with self.store.transaction() as tx:
            self.assertEqual(tx.get("SELECT spent FROM grants")[0], 500000)
            self.assertEqual(tx.get("SELECT count(*) FROM orders")[0], 5)
            self.assertEqual(tx.get("SELECT count(*) FROM traffic")[0], 5)
        self.assertEqual(verify_history(self.store, self.keys["service"].public_key())[0], 17)

    def test_concurrent_order(self):
        self.authorize()
        order = uid()
        codes = self.race([self.s.execute(self.s.proposal(order_id=order)) for _ in range(10)])
        self.assertEqual(codes.count("ok"), 1)
        self.assertEqual(codes.count("order_used"), 9)

    def test_concurrent_throttle_and_window(self):
        self.authorize(trust=self.s.trust(rpm=3))
        codes = self.race([self.s.execute(self.s.proposal("catalog")) for _ in range(12)])
        self.assertEqual(codes.count("ok"), 3)
        self.assertEqual(codes.count("rate_limited"), 9)
        self.now += 59
        self.check(self.s.execute(self.s.proposal("catalog")), "rate_limited")
        self.now += 1
        self.check(self.s.execute(self.s.proposal("catalog")))

    def test_denied_transaction_does_not_consume_rate(self):
        self.authorize(trust=self.s.trust(rpm=1))
        self.check(self.s.execute(self.s.proposal(amount=500001)), "per_order_limit")
        self.check(self.s.execute())

    def test_audit_failure_rolls_back_everything(self):
        self.authorize()
        request = self.s.signed("edge", self.s.execute())
        with patch.object(accountability, "append", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.engine.process(request)
        with self.store.transaction() as tx:
            self.assertEqual(tx.get("SELECT spent FROM grants")[0], 0)
            self.assertEqual(tx.get("SELECT count(*) FROM traffic")[0], 0)
            self.assertEqual(tx.get("SELECT count(*) FROM orders")[0], 0)
        self.assertEqual(self.engine.process(request).body.record.event.outcome, "allow")

    def test_signer_mismatch(self):
        with self.assertRaises(IntegrityError):
            self.store.initialize(self.policy.audience, "other", 1, self.engine.policy_hash)

    def test_nonce_expiry(self):
        self.authorize()
        self.now += 120
        self.check(self.s.execute(self.s.proposal("catalog")))
        with self.store.transaction() as tx:
            self.assertEqual(tx.get("SELECT count(*) FROM nonces")[0], 2)


class Audit(ProtocolCase):
    def test_export_and_verify(self):
        self.authorize()
        self.check(self.s.execute(approve=False), "approval_required")
        cmd = self.s.signed("auditor", Inspect(kind="inspect", after=1, limit=2))
        result = self.engine.process(cmd).body
        self.assertEqual([x.event.seq for x in result.records], [2, 3])
        self.assertEqual(result.record.event.seq, 4)
        public = self.keys["service"].public_key()
        point = verify_history(self.store, public)
        self.assertEqual(point[0], 4)
        self.assertEqual(verify_history(self.store, public, point), point)
        with self.assertRaises(IntegrityError):
            verify_history(self.store, public, (5, "0"*64))
        history = encode(result)
        self.assertNotIn(self.s.grant_id.encode(), history)
        self.assertNotIn(b"alice", history)
        self.assertNotIn(b"merchant.example", history)

    def test_damaged_history(self):
        self.authorize()
        with self.store.transaction() as tx:
            row = tx.get("SELECT record FROM audit WHERE seq=1")
            tx.run("UPDATE audit SET record=? WHERE seq=1",
                   (row[0].replace('"code":"ok"', '"code":"changed"'),))
        with self.assertRaises(IntegrityError):
            verify_history(self.store, self.keys["service"].public_key())

    def test_truncated_head_stops_new_decisions(self):
        self.authorize()
        with self.store.transaction() as tx:
            tx.run("DELETE FROM audit WHERE seq=2")
        with self.assertRaises(IntegrityError):
            self.engine.ready()
        with self.assertRaises(IntegrityError):
            self.run_cmd("edge", self.s.execute())
