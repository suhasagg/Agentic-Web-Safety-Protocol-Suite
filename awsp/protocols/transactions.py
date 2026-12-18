"""Reserve the full order amount in integer minor units exactly once."""
from ..config import Route
from ..errors import require
from ..models import Grant, Proposal
from ..storage import Tx


def reserve(tx: Tx, route: Route, grant: Grant, p: Proposal):
    payment = p.payment
    if route.action != "purchase":
        require(payment is None, "unexpected_payment")
        return
    require(payment is not None, "payment_required")
    require(payment.currency == grant.currency, "currency_mismatch")
    require(payment.amount <= min(route.max_amount, grant.per_order), "per_order_limit")
    inserted = tx.run("""INSERT INTO orders(origin,order_id,grant_id,amount) VALUES(?,?,?,?)
                         ON CONFLICT(origin,order_id) DO NOTHING""",
                      (p.origin, payment.order_id, grant.grant_id, payment.amount))
    require(inserted.rowcount == 1, "order_used")
    updated = tx.run("""UPDATE grants SET spent=spent+? WHERE id=? AND spent<=?""",
                     (payment.amount, grant.grant_id, grant.budget-payment.amount))
    require(updated.rowcount == 1, "budget_exceeded")
