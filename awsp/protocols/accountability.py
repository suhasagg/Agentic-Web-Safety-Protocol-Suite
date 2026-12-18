"""Signed hash-linked decision records, with independently checkable checkpoints."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..errors import IntegrityError
from ..models import Event, Record
from ..storage import Tx
from ..wire import LOG_DOMAIN, decode, digest, encode

GENESIS = (0, "0"*64)


def verify(record: Record, public: Ed25519PublicKey, previous=None) -> tuple[int, str]:
    event = record.event
    if digest(event) != record.digest:
        raise IntegrityError("event hash mismatch")
    if previous and (event.seq != previous[0]+1 or event.previous != previous[1]):
        raise IntegrityError("non-contiguous history")
    try:
        public.verify(bytes.fromhex(record.sig), LOG_DOMAIN + bytes.fromhex(record.digest))
    except InvalidSignature as exc:
        raise IntegrityError("audit signature mismatch") from exc
    return event.seq, record.digest


def head(tx: Tx, public: Ed25519PublicKey) -> tuple[int, str]:
    row = tx.get("SELECT seq,digest,record FROM audit ORDER BY seq DESC LIMIT 1")
    checkpoint = GENESIS
    if row:
        checkpoint = verify(Record.model_validate(decode(row[2].encode())), public)
        if checkpoint != (row[0], row[1]):
            raise IntegrityError("audit index mismatch")
    if (tx.meta("head") or GENESIS[1]) != checkpoint[1]:
        raise IntegrityError("audit head mismatch")
    return checkpoint


def append(tx: Tx, key: Ed25519PrivateKey, **fields) -> Record:
    number, previous = head(tx, key.public_key())
    event = Event(seq=number+1, previous=previous, **fields)
    value = digest(event)
    signature = key.sign(LOG_DOMAIN + bytes.fromhex(value)).hex()
    record = Record(event=event, digest=value, sig=signature)
    tx.run("INSERT INTO audit(seq,digest,record) VALUES(?,?,?)",
           (event.seq, value, encode(record).decode()))
    tx.put("head", value)
    return record


def page(tx: Tx, after: int, limit: int, public: Ed25519PublicKey) -> list[Record]:
    rows = tx.run("SELECT seq,digest,record FROM audit WHERE seq>? ORDER BY seq LIMIT ?",
                  (after, limit))
    result = []
    previous = GENESIS if after == 0 else None
    for seq, value, raw in rows:
        record = Record.model_validate(decode(raw.encode()))
        previous = verify(record, public, previous)
        if previous != (seq, value) or seq != after+len(result)+1:
            raise IntegrityError("audit index mismatch")
        result.append(record)
    return result
