"""Regenerate portable schemas and public test-only conformance fixtures."""
import argparse
import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from awsp.config import Policy
from awsp.models import Event, Record, Request, Response, Result
from awsp.wire import LOG_DOMAIN, digest, encode, sha, sign
from examples.environment import ROLES, Scenario, environment

DIRECTORY = Path(__file__).resolve().parents[1] / "specifications"


def vector():
    now = 1900000000
    # Public deterministic fixture material. These credentials must never be trusted.
    keys = {name: Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(("public AWSP test "+name).encode()).digest()) for name in [*ROLES, "service"]}
    keys, policy = environment(now, keys)
    scenario = Scenario(keys, policy, "f"*32, lambda: now)
    request = scenario.signed("operator", scenario.trust(), nonce="1"*32)
    event = Event(seq=1, timestamp=now, actor_hash=sha(b"operator"), command_hash=digest(request),
                  policy_hash=digest(policy), kind="trust", outcome="accepted", code="ok",
                  previous="0"*64)
    record = Record(event=event, digest=digest(event),
                    sig=keys["service"].sign(LOG_DOMAIN+bytes.fromhex(digest(event))).hex())
    response = sign(keys["service"], policy.audience, Result(kind="result", record=record, records=[]),
                    lifetime=30, now=now, nonce="2"*32)
    return policy, {"now": now, "request": request.model_dump(), "reply": response.model_dump(),
                    "server": keys["service"].public_key().public_bytes_raw().hex(),
                    "policy_hash": digest(policy), "request_hash": sha(encode(request))}


def artifacts():
    for filename, model in [("command", Request), ("result", Response), ("policy", Policy)]:
        schema = {"$schema": "https://json-schema.org/draft/2020-12/schema",
                  **model.model_json_schema()}
        yield filename+".schema.json", schema
    policy, fixture = vector()
    yield "conformance.json", fixture
    yield "policy.example.json", policy.model_dump()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, obj in artifacts():
        contents = json.dumps(obj, indent=2, sort_keys=True)+"\n"
        path = DIRECTORY / name
        if args.check:
            if path.read_text() != contents:
                raise SystemExit(f"specification drift in {name}")
        else:
            path.write_text(contents)


if __name__ == "__main__":
    main()
