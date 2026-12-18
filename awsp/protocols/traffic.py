"""Count admissions in the sliding interval (now-60, now]."""
from ..config import Policy
from ..errors import require
from ..models import Proposal, Trust
from ..storage import Tx


def admit(tx: Tx, policy: Policy, agent: str, p: Proposal, trust: Trust, now: int):
    seen = tx.get("SELECT 1 FROM traffic WHERE agent=? AND operation=?", (agent, p.operation_id))
    require(seen is None, "operation_used")
    lower = now - 60
    total, pair = tx.get("""SELECT count(*),count(CASE WHEN origin=? THEN 1 END)
                             FROM traffic WHERE agent=? AND admitted>?""", (p.origin, agent, lower))
    origin = tx.get("SELECT count(*) FROM traffic WHERE origin=? AND admitted>?",
                    (p.origin, lower))[0]
    require(total < policy.agent_rpm and pair < trust.rpm and origin < policy.origin_rpm,
            "rate_limited")
    tx.run("INSERT INTO traffic(agent,origin,operation,admitted) VALUES (?,?,?,?)",
           (agent, p.origin, p.operation_id, now))
