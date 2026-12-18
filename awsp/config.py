"""Operator-controlled policy and key registry. Loaded once per worker."""
import os
from pathlib import Path
from typing import Annotated, Self

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from .models import (Action, Amount, Currency, DataField, Digest, Identifier, Model,
                     Origin, Path as ResourcePath, Role, RPM, Time)
from .wire import decode, key_id

BLOCKED_FIELDS = frozenset({"password", "card_number", "access_token", "payment_token"})


class Key(Model):
    public: Digest
    valid_from: Time
    valid_until: Time

    @property
    def kid(self) -> str:
        return key_id(self.verifier())

    def verifier(self) -> Ed25519PublicKey:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.public))

    @model_validator(mode="after")
    def validate_window(self) -> Self:
        if self.valid_from >= self.valid_until:
            raise ValueError("empty key window")
        return self


class Principal(Model):
    id: Identifier
    role: Role
    owner: Identifier | None
    keys: list[Key] = Field(min_length=1, max_length=8)


class Route(Model):
    id: Identifier
    origin: Origin
    path: ResourcePath
    action: Action
    purposes: list[Identifier] = Field(min_length=1, max_length=32)
    fields: list[DataField] = Field(max_length=9)
    minimum_level: Annotated[int, Field(ge=1, le=3)]
    max_amount: Amount


class Policy(Model):
    audience: Identifier
    revision: Annotated[int, Field(ge=1, le=2**31-1)]
    currency: Currency
    max_budget: Amount
    agent_rpm: RPM
    origin_rpm: RPM
    principals: list[Principal] = Field(min_length=1, max_length=10000)
    routes: list[Route] = Field(min_length=1, max_length=1024)

    @model_validator(mode="after")
    def constraints(self) -> Self:
        people = {p.id: p.role for p in self.principals}
        if len(people) != len(self.principals):
            raise ValueError("principal IDs must be unique")
        if not {"admin", "gateway", "user", "agent", "auditor"} <= set(people.values()):
            raise ValueError("missing required role")
        seen = set()
        for p in self.principals:
            if p.role == "agent":
                if people.get(p.owner) != "user":
                    raise ValueError("agent must have one user owner")
            elif p.owner is not None:
                raise ValueError("only agents have owners")
            for key in p.keys:
                if key.kid in seen:
                    raise ValueError("key reused across credentials")
                seen.add(key.kid)
        if len({r.id for r in self.routes}) != len(self.routes):
            raise ValueError("duplicate route")
        if len({(r.origin, r.path) for r in self.routes}) != len(self.routes):
            raise ValueError("route aliases are prohibited")
        for r in self.routes:
            if BLOCKED_FIELDS.intersection(r.fields):
                raise ValueError("restricted fields in policy")
            if (r.action == "purchase") != (r.max_amount > 0) or r.max_amount > self.max_budget:
                raise ValueError("inconsistent route amount")
            if r.action == "read" and r.fields:
                raise ValueError("read routes are bodyless")
            if r.action != "read" and r.minimum_level < 2:
                raise ValueError("writes require trust level 2 or higher")
            if r.action == "purchase" and not {"sku", "quantity"} <= set(r.fields):
                raise ValueError("purchase requires SKU and quantity")
            if r.action == "purchase" and r.minimum_level != 3:
                raise ValueError("purchase requires trust level 3")
        return self


class Registry:
    def __init__(self, policy: Policy):
        self.policy = policy.model_copy(deep=True)
        self.people = {p.id: p for p in self.policy.principals}
        self.routes = {r.id: r for r in self.policy.routes}
        self.keys = {k.kid: (p, k) for p in self.people.values() for k in p.keys}


def load_policy(path: str) -> Policy:
    return Policy.model_validate(decode(Path(path).read_bytes()))


def load_seed(path: str) -> Ed25519PrivateKey:
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_mode & 0o077:
            raise PermissionError("signing seed must have mode 0400 or 0600")
        return Ed25519PrivateKey.from_private_bytes(f.read(33))
