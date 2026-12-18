"""Closed AWSP/1 wire types. Every field, including nullable fields, is required."""
from typing import Annotated, Generic, Literal, Self, TypeVar

from pydantic import BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]
UniqueID = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Signature = Annotated[str, Field(pattern=r"^[a-f0-9]{128}$")]
Time = Annotated[int, Field(ge=0, le=253402300799)]
Amount = Annotated[int, Field(ge=0, le=9_000_000_000_000)]
Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
RPM = Annotated[int, Field(ge=1, le=100_000)]
Origin = Annotated[str, Field(
    min_length=11, max_length=261,
    pattern=r"^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
)]
Path = Annotated[str, Field(pattern=r"^(/[a-zA-Z0-9_-]+)+$", max_length=192)]
Action = Literal["read", "submit", "purchase"]
DataField = Literal["email", "shipping_address", "display_name", "sku", "quantity",
                    "payment_token", "password", "card_number", "access_token"]
Source = Literal["human", "schedule", "web", "tool", "mixed"]
Signal = Literal["instruction_override", "secret_request", "hidden_control", "unclassified"]
Role = Literal["user", "agent", "gateway", "admin", "auditor"]
T = TypeVar("T")


class Model(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)

    @model_validator(mode="after")
    def unique_lists(self) -> Self:
        for name in type(self).model_fields:
            values = getattr(self, name)
            if isinstance(values, list) and values and isinstance(values[0], str):
                if len(values) != len(set(values)):
                    raise ValueError("duplicate entries")
        return self


class Signed(Model, Generic[T]):
    v: Literal["AWSP/1"]
    aud: Identifier
    kid: Digest
    iat: Time
    exp: Time
    nonce: UniqueID
    body: T
    sig: Signature


class Trust(Model):
    kind: Literal["trust"]
    agent: Identifier
    origin: Origin
    revision: Annotated[int, Field(ge=1, le=2**31-1)]
    level: Annotated[int, Field(ge=0, le=3)]
    rpm: RPM
    until: Time


class Grant(Model):
    kind: Literal["grant"]
    grant_id: UniqueID
    agent: Identifier
    origin: Origin
    revision: Annotated[int, Field(ge=1, le=2**31-1)]
    routes: list[Identifier] = Field(min_length=1, max_length=64)
    fields: list[DataField] = Field(max_length=9)
    purpose: Identifier
    currency: Currency
    per_order: Amount
    budget: Amount
    until: Time


class Payment(Model):
    order_id: UniqueID
    amount: Annotated[int, Field(gt=0, le=9_000_000_000_000)]
    currency: Currency


class Proposal(Model):
    kind: Literal["propose"]
    operation_id: UniqueID
    grant_id: UniqueID
    route: Identifier
    origin: Origin
    path: Path
    action: Action
    purpose: Identifier
    payload_hash: Digest
    payment: Payment | None


class Evidence(Model):
    source: Source
    signals: list[Signal] = Field(max_length=4)
    fields: list[DataField] = Field(max_length=9)


class Approval(Model):
    kind: Literal["approve"]
    binding: Digest


class Execute(Model):
    kind: Literal["execute"]
    proposal: Signed[Proposal]
    evidence: Evidence
    approval: Signed[Approval] | None


class Revoke(Model):
    kind: Literal["revoke"]
    target: Literal["grant", "principal", "key"]
    identifier: Identifier


class Inspect(Model):
    kind: Literal["inspect"]
    after: Annotated[int, Field(ge=0, le=2**53-1)]
    limit: Annotated[int, Field(ge=1, le=100)]


Command = Annotated[Trust | Grant | Execute | Revoke | Inspect, Field(discriminator="kind")]
Request = Signed[Command]


class Event(Model):
    seq: Annotated[int, Field(ge=1, le=2**53-1)]
    timestamp: Time
    actor_hash: Digest
    command_hash: Digest
    policy_hash: Digest
    kind: Literal["trust", "grant", "execute", "revoke", "inspect"]
    outcome: Literal["accepted", "allow", "deny"]
    code: Identifier
    previous: Digest


class Record(Model):
    event: Event
    digest: Digest
    sig: Signature


class Result(Model):
    kind: Literal["result"]
    record: Record
    records: list[Record] = Field(max_length=100)


Response = Signed[Result]
