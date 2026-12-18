"""Compose all protocol checks at one serialization point."""
import time
from collections.abc import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import Policy, Principal, Registry
from .errors import AuthenticationError, Denied, IntegrityError, require
from .models import Execute, Grant, Inspect, Request, Response, Result, Revoke, Trust
from .protocols import (accountability, authorization, consent, identity, privacy,
                        prompt_injection, revocation, traffic, transactions, trust)
from .storage import Store, Tx
from .wire import MAX_BODY, decode, digest, encode, key_id, sha, sign


def parse(raw: bytes) -> Request:
    if len(raw) > MAX_BODY:
        raise ValueError("message too large")
    return Request.model_validate(decode(raw))


class Engine:
    def __init__(self, policy: Policy, store: Store, signer: Ed25519PrivateKey,
                 clock: Callable[[], float] = time.time):
        self.registry = Registry(policy)
        self.store, self.signer, self.clock = store, signer, clock
        self.policy_hash = digest(policy)
        self.kid = key_id(signer.public_key())
        if self.kid in self.registry.keys:
            raise ValueError("dedicated service key required")
        self.store.initialize(policy.audience, self.kid, policy.revision, self.policy_hash)

    def _check_state(self, tx: Tx, now: int):
        if (tx.meta("policy") != self.policy_hash or tx.meta("signer") != self.kid
                or tx.meta("audience") != self.registry.policy.audience):
            raise IntegrityError("worker configuration changed")
        if now < int(tx.meta("last_time") or 0):
            raise IntegrityError("clock moved backwards")

    def ready(self):
        with self.store.transaction() as tx:
            self._check_state(tx, int(self.clock()))
            accountability.head(tx, self.signer.public_key())

    def process(self, request: Request) -> Response:
        # Take an independent snapshot, even for callers passing mutable nested lists.
        request = parse(encode(request))
        registry = self.registry
        actor = identity.authenticate(registry, request, int(self.clock()))
        with self.store.transaction() as tx:
            now = int(self.clock())
            self._check_state(tx, now)
            tx.run("DELETE FROM nonces WHERE expires<=?", (now,))
            try:
                identity.consume(tx, actor, request, now)
            except Denied as exc:
                raise AuthenticationError() from exc
            tx.put("last_time", str(now))
            tx.run("SAVEPOINT decision")
            records = []
            ttl = 30
            outcome, code = "accepted", "ok"
            cmd = request.body
            try:
                if isinstance(cmd, Trust):
                    trust.publish(tx, registry, actor, request.kid, cmd, now)
                elif isinstance(cmd, Grant):
                    consent.issue(tx, registry, actor, request.kid, cmd, now)
                elif isinstance(cmd, Revoke):
                    revocation.revoke(tx, registry, actor, cmd, now)
                elif isinstance(cmd, Inspect):
                    require(actor.role == "auditor", "role_denied")
                    records = accountability.page(tx, cmd.after, cmd.limit, self.signer.public_key())
                elif isinstance(cmd, Execute):
                    deadline = self._execute(tx, actor, cmd, now)
                    ttl = min(5, deadline-now, request.exp-now)
                    outcome = "allow"
                else:
                    raise Denied("unknown_command")
            except Denied as exc:
                tx.run("ROLLBACK TO SAVEPOINT decision")
                outcome, code = "deny", exc.code
            tx.run("RELEASE SAVEPOINT decision")
            record = accountability.append(
                tx, self.signer, timestamp=now, actor_hash=sha(actor.id.encode()),
                command_hash=digest(request), policy_hash=self.policy_hash,
                kind=cmd.kind, outcome=outcome, code=code)
            result = Result(kind="result", record=record, records=records)
            reply = sign(self.signer, request.aud, result, lifetime=ttl, now=now)
        # Context manager has committed. A failed commit must never return a permission.
        return Response.model_validate(reply.model_dump())

    def _execute(self, tx: Tx, gateway: Principal, cmd: Execute, now: int) -> int:
        require(gateway.role == "gateway", "role_denied")
        reg = self.registry
        try:
            agent = identity.authenticate(reg, cmd.proposal, now)
        except AuthenticationError as exc:
            raise Denied("invalid_proposal") from exc
        require(agent.role == "agent", "agent_required")
        identity.consume(tx, agent, cmd.proposal, now)
        p = cmd.proposal.body
        g = consent.lookup(tx, reg, p.grant_id, agent, now)
        statement = trust.current(tx, reg, agent.id, p.origin, g.revision, now)
        route = authorization.authorize(reg, agent, agent.owner, g, statement, p)
        prompt_injection.check(cmd.evidence, p.action)
        privacy.check(cmd.evidence, route, g, p)
        consent.confirm(tx, reg, agent.owner, cmd, now)
        traffic.admit(tx, reg.policy, agent.id, p, statement, now)
        transactions.reserve(tx, route, g, p)
        return min(cmd.proposal.exp, cmd.approval.exp if cmd.approval else cmd.proposal.exp,
                   g.until, statement.until)
