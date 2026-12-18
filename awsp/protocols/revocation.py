"""Durable, monotonic revocation. There is no un-revoke operation."""
from ..config import Principal, Registry
from ..errors import require
from ..models import Revoke
from ..storage import Tx


def active(tx: Tx, target: str, identifier: str):
    row = tx.get("SELECT 1 FROM revocations WHERE target=? AND identifier=?", (target, identifier))
    require(row is None, "revoked_" + target)


def revoke(tx: Tx, registry: Registry, actor: Principal, cmd: Revoke, now: int):
    target, identifier = cmd.target, cmd.identifier
    require(actor.role == "admin" or (actor.role == "user" and target == "grant"), "role_denied")
    if target == "grant":
        row = tx.get("SELECT owner FROM grants WHERE id=?", (identifier,))
        require(bool(row) and (actor.role == "admin" or row[0] == actor.id), "grant_unavailable")
    elif target == "key":
        require(identifier in registry.keys, "unknown_key")
    else:
        require(identifier in registry.people, "unknown_principal")
    tx.run("""INSERT INTO revocations(target,identifier,revoked_at) VALUES (?,?,?)
              ON CONFLICT(target,identifier) DO NOTHING""", (target, identifier, now))
