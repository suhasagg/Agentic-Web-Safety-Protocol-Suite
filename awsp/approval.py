"""Offline confirmation on the user's trusted device. Keep this process outside the agent."""
import json
import time
from collections.abc import Callable
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import Policy, Registry
from .errors import require
from .models import Approval, Proposal, Signed, Source
from .protocols import identity, prompt_injection
from .sdk import prepare
from .wire import approval_for, decode, encode, key_id, sign


def review(policy: Policy, user_key: Ed25519PrivateKey, proposal: Signed[Proposal],
           data: dict[str, Any], source: Source, confirm: Callable[[str], bool],
           clock: Callable[[], float] = time.time) -> Signed[Approval]:
    """Reconstruct the delivery, show all material values, then sign only explicit consent."""
    registry = Registry(policy)
    proposal = Signed[Proposal].model_validate(decode(encode(proposal)))
    agent = identity.authenticate(registry, proposal, int(clock()))
    owner = registry.keys.get(key_id(user_key.public_key()))
    require(owner is not None and owner[0].role == "user" and agent.role == "agent"
            and owner[0].id == agent.owner, "owner_mismatch")
    p = proposal.body
    route = registry.routes.get(p.route)
    require(route is not None and route.action in ("purchase", "submit"), "route_denied")
    require(p.purpose in route.purposes, "purpose_denied")
    if p.payment:
        require(p.payment.currency == policy.currency and p.payment.amount <= route.max_amount,
                "invalid_amount")
    delivery, evidence = prepare(route, proposal, data, source)
    prompt_injection.check(evidence, route.action)
    display = dict(agent=agent.id, owner=owner[0].id, audience=policy.audience, source=source,
                   purpose=p.purpose, action=p.action, url=delivery.origin+delivery.path,
                   operation_id=p.operation_id, grant_id=p.grant_id, expires=proposal.exp,
                   amount_unit="minor units", contents=decode(delivery.body))
    require(confirm(json.dumps(display, indent=2, ensure_ascii=True, sort_keys=True)) is True,
            "user_declined")
    now = int(clock())
    expires = min(now+60, proposal.exp, owner[1].valid_until)
    require(owner[1].valid_from <= now < expires and now >= proposal.iat, "approval_lifetime")
    return sign(user_key, proposal.aud, approval_for(proposal, evidence),
                lifetime=expires-now, now=now)
