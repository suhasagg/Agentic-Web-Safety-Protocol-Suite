"""Verify the signing key, deployment, lifetime and unique proof of possession."""
from cryptography.exceptions import InvalidSignature

from ..config import Principal, Registry
from ..errors import AuthenticationError, require
from ..models import Signed
from ..storage import Tx
from ..wire import verify_signature
from .revocation import active


def authenticate(registry: Registry, msg: Signed, now: int) -> Principal:
    entry = registry.keys.get(msg.kid)
    if entry is None or msg.aud != registry.policy.audience:
        raise AuthenticationError()
    actor, key = entry
    if not (key.valid_from <= msg.iat <= now < msg.exp <= key.valid_until
            and msg.exp - msg.iat <= 120):
        raise AuthenticationError()
    try:
        verify_signature(key.verifier(), msg)
    except InvalidSignature as exc:
        raise AuthenticationError() from exc
    return actor


def consume(tx: Tx, actor: Principal, msg: Signed, now: int):
    require(msg.iat <= now < msg.exp, "expired")
    active(tx, "principal", actor.id)
    active(tx, "key", msg.kid)
    changed = tx.run("""INSERT INTO nonces(kid,nonce,expires) VALUES (?,?,?)
                        ON CONFLICT(kid,nonce) DO NOTHING""", (msg.kid, msg.nonce, msg.exp))
    require(changed.rowcount == 1, "replay")


def issuer_active(tx: Tx, registry: Registry, issuer: str, kid: str, role: str, now: int):
    active(tx, "principal", issuer)
    active(tx, "key", kid)
    item = registry.keys.get(kid)
    require(item is not None and item[0].id == issuer and item[0].role == role
            and item[1].valid_from <= now < item[1].valid_until, "issuer_inactive")
