"""Deterministic encoding for the closed AWSP message vocabulary."""
import hashlib
import json
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel

from .models import Approval, Evidence, Proposal, Signed

MAX_BODY = 32768
DOMAIN = b"AWSP/1\x00envelope\x00"
LOG_DOMAIN = b"AWSP/1\x00audit\x00"


def _pairs(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("duplicate object key")
        obj[k] = v
    return obj


def _reject(value):
    raise ValueError("unsupported JSON number")


def decode(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs, parse_float=_reject,
                      parse_constant=_reject)


def _check(value: Any) -> None:
    if value is None or type(value) is bool:
        return
    if type(value) is int and abs(value) < 2**53:
        return
    if isinstance(value, str) and value.isascii() and all(" " <= c <= "~" for c in value):
        return
    if type(value) is list:
        for item in value:
            _check(item)
        return
    if type(value) is dict:
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError("string keys required")
            _check(k)
            _check(v)
        return
    raise ValueError("outside AWSP/1 encoding profile")


def encode(value: Any) -> bytes:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def digest(obj: Any) -> str:
    return sha(encode(obj))


def key_id(public: Ed25519PublicKey) -> str:
    return sha(public.public_bytes_raw())


def sign(key: Ed25519PrivateKey, audience: str, body: BaseModel, *, lifetime: int = 60,
         now: int | None = None, nonce: str | None = None) -> Signed:
    now = int(time.time()) if now is None else now
    data = dict(v="AWSP/1", aud=audience, kid=key_id(key.public_key()), iat=now,
                exp=now+lifetime, nonce=nonce or secrets.token_hex(16),
                body=body.model_dump(mode="json"))
    return Signed[type(body)].model_validate(
        {**data, "sig": key.sign(DOMAIN + encode(data)).hex()})


def verify_signature(public: Ed25519PublicKey, message: Signed) -> None:
    unsigned = message.model_dump(mode="json", exclude={"sig"})
    public.verify(bytes.fromhex(message.sig), DOMAIN + encode(unsigned))


def approval_for(proposal: Signed[Proposal], evidence: Evidence) -> Approval:
    binding = {"proposal": proposal.model_dump(), "evidence": evidence.model_dump()}
    return Approval(kind="approve", binding=sha(b"AWSP/1\x00approval\x00" + encode(binding)))
