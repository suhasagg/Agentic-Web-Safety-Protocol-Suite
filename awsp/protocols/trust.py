"""An administrative attestation binds one agent to one HTTPS origin."""
from ..config import Principal, Registry
from ..errors import require
from ..models import Trust
from ..storage import Tx
from ..wire import decode, encode
from .identity import issuer_active
from .revocation import active


def publish(tx: Tx, registry: Registry, actor: Principal, kid: str, cmd: Trust, now: int):
    require(actor.role == "admin", "role_denied")
    agent = registry.people.get(cmd.agent)
    require(agent is not None and agent.role == "agent", "unknown_agent")
    active(tx, "principal", cmd.agent)
    require(any(r.origin == cmd.origin for r in registry.routes.values()), "unknown_origin")
    require(now < cmd.until <= min(now + 30 * 86400, registry.keys[kid][1].valid_until),
            "trust_lifetime")
    row = tx.get("SELECT revision FROM trust WHERE agent=? AND origin=?", (cmd.agent, cmd.origin))
    require(cmd.revision == (row[0] if row else 0) + 1, "trust_revision")
    tx.run("""INSERT INTO trust(agent,origin,revision,issuer,kid,policy,document) VALUES(?,?,?,?,?,?,?)
              ON CONFLICT(agent,origin) DO UPDATE SET revision=excluded.revision,
              issuer=excluded.issuer, kid=excluded.kid, policy=excluded.policy, document=excluded.document""",
           (cmd.agent, cmd.origin, cmd.revision, actor.id, kid, tx.meta("policy"), encode(cmd).decode()))


def current(tx: Tx, registry: Registry, agent: str, origin: str, revision: int, now: int) -> Trust:
    row = tx.get("SELECT issuer,kid,document,policy FROM trust WHERE agent=? AND origin=?", (agent, origin))
    require(row is not None, "trust_missing")
    require(row[3] == tx.meta("policy"), "policy_changed")
    issuer_active(tx, registry, row[0], row[1], "admin", now)
    statement = Trust.model_validate(decode(row[2].encode()))
    require(statement.revision == revision, "trust_changed")
    require(now < statement.until and statement.level > 0, "trust_inactive")
    return statement
