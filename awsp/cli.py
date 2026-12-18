"""Offline operator commands. No secret is written to stdout."""
import argparse
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .config import load_policy
from .errors import IntegrityError
from .protocols import accountability
from .storage import Store
from .wire import digest, key_id


def verify_history(store: Store, public: Ed25519PublicKey, anchor=None):
    previous = accountability.GENESIS
    matched = anchor is None or tuple(anchor) == previous
    with store.transaction() as tx:
        if key_id(public) != tx.meta("signer"):
            raise IntegrityError("unrecognized service key")
        while records := accountability.page(tx, previous[0], 500, public):
            for record in records:
                previous = accountability.verify(record, public, previous)
                if anchor and tuple(anchor) == previous:
                    matched = True
        if previous != accountability.head(tx, public) or not matched:
            raise IntegrityError("checkpoint missing or history truncated")
    return previous


def main():
    parser = argparse.ArgumentParser(prog="awsp")
    commands = parser.add_subparsers(dest="command", required=True)
    keygen = commands.add_parser("keygen")
    keygen.add_argument("path")
    check = commands.add_parser("check-policy")
    check.add_argument("path")
    verify = commands.add_parser("verify-audit")
    verify.add_argument("--public", required=True, help="pinned service public key in hex")
    verify.add_argument("--anchor", help="previous checkpoint JSON file")
    args = parser.parse_args()
    if args.command == "keygen":
        key = Ed25519PrivateKey.generate()
        fd = os.open(args.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes_raw())
        print(json.dumps({"public": key.public_key().public_bytes_raw().hex(),
                          "kid": key_id(key.public_key())}))
    elif args.command == "check-policy":
        print(digest(load_policy(args.path)))
    else:
        anchor = json.loads(Path(args.anchor).read_text()) if args.anchor else None
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public))
        print(json.dumps(verify_history(Store(os.environ["AWSP_DATABASE"]), public, anchor)))


if __name__ == "__main__":
    main()
