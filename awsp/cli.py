"""Offline administration and interactive owner approval."""
import argparse
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .analysis import review_history
from .approval import review
from .models import Proposal, Signed
from .config import load_seed, load_policy
from .errors import IntegrityError
from .protocols import accountability
from .storage import Store
from .wire import decode, digest, encode, key_id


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
    approve = commands.add_parser("approve")
    for name in ("policy", "user-key", "proposal", "data", "output"):
        approve.add_argument("--"+name, required=True)
    approve.add_argument("--source", choices=["human", "schedule"], required=True)
    simulate = commands.add_parser("simulate-limit")
    simulate.add_argument("--public", required=True)
    simulate.add_argument("--rpm", type=int, required=True)
    args = parser.parse_args()
    if args.command == "keygen":
        key = Ed25519PrivateKey.generate()
        fd = os.open(args.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes_raw())
        print(json.dumps({"public": key.public_key().public_bytes_raw().hex(),
                          "kid": key_id(key.public_key())}))
    elif args.command == "approve":
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            raise SystemExit("approval requires an interactive terminal")

        def confirm(summary):
            print(summary)
            return input("Type APPROVE to sign this single operation > ") == "APPROVE"

        proposal = Signed[Proposal].model_validate(decode(Path(args.proposal).read_bytes()))
        approval = review(load_policy(args.policy), load_seed(args.user_key), proposal,
                          decode(Path(args.data).read_bytes()), args.source, confirm)
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encode(approval))
    elif args.command == "simulate-limit":
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public))
        print(json.dumps(review_history(Store(os.environ["AWSP_DATABASE"]), public, args.rpm)))
    elif args.command == "check-policy":
        print(digest(load_policy(args.path)))
    else:
        anchor = json.loads(Path(args.anchor).read_text()) if args.anchor else None
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public))
        print(json.dumps(verify_history(Store(os.environ["AWSP_DATABASE"]), public, anchor)))


if __name__ == "__main__":
    main()
