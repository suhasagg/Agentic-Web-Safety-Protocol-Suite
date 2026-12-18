from awsp.analysis import review_history
from awsp.approval import review
from awsp.errors import Denied, IntegrityError
from .support import ProtocolCase


class Review(ProtocolCase):
    def setUp(self):
        super().setUp()
        self.authorize()
        self.cart = {"sku": "shoe-42", "quantity": 1}
        self.cmd = self.s.execute(approve=False)

    def approve(self, confirm, *, owner="alice", source="human"):
        return review(self.policy, self.keys[owner], self.cmd.proposal, self.cart, source,
                      confirm, self.clock)

    def test_offline_review(self):
        def confirm(text):
            for value in ("https://merchant.example/checkout", "125000", "INR",
                          "shoe-42", "shopping", "assistant"):
                self.assertIn(value, text)
            return True
        approval = self.approve(confirm)
        self.check(self.cmd.model_copy(update={"approval": approval}))

    def test_untrusted_input_never_shown_as_authorized(self):
        with self.assertRaises(Denied):
            self.approve(lambda _: self.fail("unexpected confirmation"), source="mixed")

    def test_wrong_owner(self):
        with self.assertRaises(Denied):
            self.approve(lambda _: True, owner="bob")

    def test_expired_while_reviewing(self):
        def slow(_):
            self.now += 60
            return True
        with self.assertRaises(Denied):
            self.approve(slow)

    def test_rejection(self):
        with self.assertRaises(Denied):
            self.approve(lambda _: False)

    def test_missing_payment_fields(self):
        self.check(self.s.execute(fields=[]), "missing_cart_fields")

    def test_offline_simulation_no_side_effects(self):
        for _ in range(3):
            self.check(self.s.execute(self.s.proposal("catalog")))
        self.check(self.cmd, "approval_required")
        report = review_history(self.store, self.keys["service"].public_key(), 2)
        self.assertEqual(report["additional_denials"], 1)
        self.assertEqual(report["execution_codes"]["approval_required"], 1)
        self.assertEqual(report["checkpoint"][0], 6)
        event = self.check(self.s.execute(self.s.proposal("catalog")))
        self.assertEqual(event.seq, 7)

    def test_reviewer_rejects_incomplete_snapshot(self):
        self.check(self.s.execute())
        with self.store.transaction() as tx:
            tx.run("DELETE FROM traffic")
        with self.assertRaises(IntegrityError):
            review_history(self.store, self.keys["service"].public_key(), 3)
