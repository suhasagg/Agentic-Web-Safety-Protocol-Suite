"""Isolated development fixtures. Never share private keys across production roles."""
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from awsp.config import Key, Policy, Principal, Route
from awsp.models import Evidence, Execute, Grant, Payment, Proposal, Trust
from awsp.sdk import payload
from awsp.wire import approval_for, sha, sign

ORIGIN = "https://merchant.example"
AUDIENCE = "demo-gateway"
ROLES = {"alice": "user", "bob": "user", "assistant": "agent", "backup": "agent",
         "operator": "admin", "auditor": "auditor", "edge": "gateway"}


def uid() -> str:
    return secrets.token_hex(16)


def environment(now: int, keys=None, **overrides):
    keys = keys or {name: Ed25519PrivateKey.generate() for name in [*ROLES, "service"]}
    people = [
        Principal(id=name, role=role, owner="alice" if role == "agent" else None,
                  keys=[Key(public=keys[name].public_key().public_bytes_raw().hex(),
                            valid_from=now-60, valid_until=now+10*86400)])
        for name, role in ROLES.items()
    ]
    routes = [
        Route(id="catalog", origin=ORIGIN, path="/catalog", action="read",
              purposes=["shopping"], fields=[], minimum_level=1, max_amount=0),
        Route(id="notify", origin=ORIGIN, path="/notify", action="submit",
              purposes=["shopping"], fields=["email", "display_name"], minimum_level=2,
              max_amount=0),
        Route(id="checkout", origin=ORIGIN, path="/checkout", action="purchase",
              purposes=["shopping"], fields=["sku", "quantity", "shipping_address"],
              minimum_level=3, max_amount=500000),
    ]
    values = dict(audience=AUDIENCE, revision=1, currency="INR", max_budget=1000000,
                  agent_rpm=100, origin_rpm=200, principals=people, routes=routes)
    return keys, Policy(**(values | overrides))


@dataclass
class Scenario:
    keys: dict
    policy: Policy
    grant_id: str
    clock: object = time.time

    def signed(self, who, cmd, **kw):
        return sign(self.keys[who], self.policy.audience, cmd, now=int(self.clock()), **kw)

    def trust(self, **changes):
        return Trust(**(dict(kind="trust", agent="assistant", origin=ORIGIN, revision=1,
                             level=3, rpm=50, until=int(self.clock())+3600) | changes))

    def grant(self, **changes):
        return Grant(**(dict(kind="grant", grant_id=self.grant_id, agent="assistant",
                             origin=ORIGIN, revision=1, routes=["catalog", "checkout", "notify"],
                             fields=["sku", "quantity", "email"], purpose="shopping", currency="INR",
                             per_order=500000, budget=500000, until=int(self.clock())+1800) | changes))

    def proposal(self, route_id="checkout", amount=125000, data=None, order_id=None,
                 agent="assistant", **changes):
        route = next(r for r in self.policy.routes if r.id == route_id)
        payment = None
        if route.action == "purchase":
            payment = Payment(order_id=order_id or uid(), amount=amount, currency="INR")
        if data is None:
            data = {"sku": "shoe-42", "quantity": 1} if payment else {}
        params = dict(kind="propose", operation_id=uid(), grant_id=self.grant_id, route=route_id,
                      origin=route.origin, path=route.path, purpose="shopping", action=route.action,
                      payment=payment, payload_hash=sha(payload(route, data, payment)))
        return self.signed(agent, Proposal(**(params | changes)))

    def execute(self, proposal=None, *, source="human", signals=None, fields=None,
                approve=True, approver="alice"):
        proposal = proposal or self.proposal()
        if fields is None:
            fields = ["quantity", "sku"] if proposal.body.action == "purchase" else []
        evidence = Evidence(source=source, signals=signals or [], fields=fields)
        approval = None
        if approve and proposal.body.action != "read":
            approval = self.signed(approver, approval_for(proposal, evidence))
        return Execute(kind="execute", proposal=proposal, evidence=evidence, approval=approval)
