"""User-issued grants and confirmations bound to a specific operation and context."""
from ..config import Principal, Registry
from ..errors import AuthenticationError, Denied, require
from ..models import Execute, Grant
from ..storage import Tx
from ..wire import approval_for, decode, encode
from . import authorization, identity, revocation, trust


def issue(tx: Tx, registry: Registry, actor: Principal, kid: str, g: Grant, now: int):
    require(actor.role == "user", "role_denied")
    agent = registry.people.get(g.agent)
    require(agent is not None and agent.owner == actor.id, "owner_mismatch")
    revocation.active(tx, "principal", g.agent)
    statement = trust.current(tx, registry, g.agent, g.origin, g.revision, now)
    require(now < g.until <= min(statement.until, now + 86400, registry.keys[kid][1].valid_until),
            "grant_lifetime")
    routes = [authorization.eligible(registry, r, g, statement) for r in g.routes]
    require(set(g.fields) <= {field for r in routes for field in r.fields}, "field_scope")
    require(g.currency == registry.policy.currency, "currency_mismatch")
    purchase_limits = [r.max_amount for r in routes if r.action == "purchase"]
    if purchase_limits:
        require({"sku", "quantity"} <= set(g.fields), "missing_cart_fields")
        require(0 < g.per_order <= min(purchase_limits)
                and g.per_order <= g.budget <= registry.policy.max_budget, "grant_limit")
    else:
        require(g.budget == g.per_order == 0, "grant_limit")
    inserted = tx.run("""INSERT INTO grants(id,owner,kid,policy,document) VALUES (?,?,?,?,?)
                         ON CONFLICT(id) DO NOTHING""",
                      (g.grant_id, actor.id, kid, tx.meta("policy"), encode(g).decode()))
    require(inserted.rowcount == 1, "grant_exists")


def lookup(tx: Tx, registry: Registry, grant_id: str, agent: Principal, now: int) -> Grant:
    row = tx.get("SELECT owner,kid,policy,document FROM grants WHERE id=?", (grant_id,))
    require(row is not None and row[0] == agent.owner, "grant_unavailable")
    revocation.active(tx, "grant", grant_id)
    require(row[2] == tx.meta("policy"), "policy_changed")
    identity.issuer_active(tx, registry, row[0], row[1], "user", now)
    g = Grant.model_validate(decode(row[3].encode()))
    require(now < g.until, "grant_expired")
    return g


def confirm(tx: Tx, registry: Registry, owner: str, cmd: Execute, now: int):
    approval = cmd.approval
    if cmd.proposal.body.action == "read":
        require(approval is None, "unexpected_approval")
        return
    require(approval is not None, "approval_required")
    try:
        user = identity.authenticate(registry, approval, now)
    except AuthenticationError as exc:
        raise Denied("invalid_approval") from exc
    require(user.role == "user" and user.id == owner, "approver_mismatch")
    require(approval.exp - approval.iat <= 60 and cmd.proposal.iat <= approval.iat,
            "approval_lifetime")
    require(approval.body == approval_for(cmd.proposal, cmd.evidence), "approval_mismatch")
    identity.consume(tx, user, approval, now)
