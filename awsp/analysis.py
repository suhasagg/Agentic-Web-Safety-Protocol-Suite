"""Offline assessment over a trusted snapshot. This module never changes policy."""
from collections import Counter, defaultdict, deque

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .errors import IntegrityError
from .protocols import accountability
from .storage import Store
from .wire import key_id


def review_history(snapshot: Store, public: Ed25519PublicKey, candidate_agent_rpm: int) -> dict:
    """Replay a candidate agent ceiling over previous admissions in their original order."""
    if type(candidate_agent_rpm) is not int or not 1 <= candidate_agent_rpm <= 100000:
        raise ValueError("invalid rate limit")
    counts = Counter()
    history = defaultdict(deque)
    admitted, excluded = 0, 0
    with snapshot.transaction() as tx:
        if tx.meta("signer") != key_id(public):
            raise IntegrityError("service key mismatch")
        previous = accountability.GENESIS
        while page := accountability.page(tx, previous[0], 500, public):
            for item in page:
                previous = accountability.verify(item, public, previous)
                event = item.event
                if event.kind == "execute":
                    counts[event.code] += 1
        if previous != accountability.head(tx, public):
            raise IntegrityError("history incomplete")
        for agent, timestamp, _ in tx.run(
                "SELECT agent,admitted,operation FROM traffic ORDER BY admitted,agent,operation"):
            window = history[agent]
            while window and window[0] <= timestamp-60:
                window.popleft()
            admitted += 1
            if len(window) >= candidate_agent_rpm:
                excluded += 1
            else:
                window.append(timestamp)
    if counts["ok"] != admitted:
        raise IntegrityError("traffic count differs from signed admissions")
    return {"checkpoint": previous, "execution_codes": dict(counts),
            "admitted": admitted, "candidate_agent_rpm": candidate_agent_rpm,
            "additional_denials": excluded, "requires_operator_review": True}
