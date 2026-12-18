"""Client and trusted enforcement point for the AWSP/1 HTTPS profile."""
import http.client
import json
import re
import ssl
import time
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .config import Route
from .errors import Denied, IntegrityError
from .models import (Approval, Evidence, Execute, Payment, Proposal, Request, Response,
                     Signed, Source)
from .protocols import accountability, prompt_injection
from .wire import decode, digest, encode, key_id, sha, sign, verify_signature

MAX_RESPONSE = 256 * 1024


def verify_reply(response: Response, request: Signed, server: Ed25519PublicKey, now: int,
                 expected_policy: str | None = None):
    event = response.body.record.event
    if response.kid != key_id(server) or response.aud != request.aud:
        raise IntegrityError("wrong service")
    try:
        verify_signature(server, response)
    except InvalidSignature as exc:
        raise IntegrityError("invalid service signature") from exc
    accountability.verify(response.body.record, server)
    if not (request.iat <= response.iat == event.timestamp <= now < response.exp
            and response.exp-response.iat <= 30):
        raise IntegrityError("stale receipt")
    if event.command_hash != digest(request) or event.kind != request.body.kind:
        raise IntegrityError("receipt is for a different command")
    if expected_policy is not None and event.policy_hash != expected_policy:
        raise IntegrityError("unexpected policy")
    if event.outcome == "deny":
        raise Denied(event.code)
    if request.body.kind == "execute":
        if event.outcome != "allow" or response.exp > min(request.exp, response.iat+5):
            raise IntegrityError("no fresh execution permission")
    elif event.outcome != "accepted":
        raise IntegrityError("wrong receipt type")


def https_transport(origin: str, context: ssl.SSLContext | None = None,
                    timeout: float = 4.0) -> Callable[[bytes], bytes]:
    """One request, no ambient proxies, redirects or retry on an ambiguous outcome."""
    url = urlsplit(origin)
    if (not url.hostname or origin != "https://" + url.hostname
            or not re.fullmatch(r"[a-z0-9.-]+", url.hostname)):
        raise ValueError("expected HTTPS origin without path or port")
    context = context or ssl.create_default_context()
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("certificate and hostname verification are required")

    def send(raw: bytes) -> bytes:
        connection = http.client.HTTPSConnection(url.hostname, timeout=timeout, context=context)
        try:
            connection.request("POST", "/v1/commands", raw, {"Content-Type": "application/json"})
            result = connection.getresponse()
            if result.status != 200 or result.headers.get_content_type() != "application/json":
                raise IntegrityError("decision unavailable")
            data = result.read(MAX_RESPONSE+1)
            if len(data) > MAX_RESPONSE:
                raise IntegrityError("oversize receipt")
            return data
        finally:
            connection.close()
    return send


@dataclass(frozen=True)
class Client:
    audience: str
    key: Ed25519PrivateKey
    server: Ed25519PublicKey
    transport: Callable[[bytes], bytes]
    policy_hash: str
    clock: Callable[[], float] = time.time

    def issue(self, body) -> Response:
        msg = sign(self.key, self.audience, body, now=int(self.clock()))
        request = Request.model_validate(msg.model_dump())
        raw = self.transport(encode(request))
        if len(raw) > MAX_RESPONSE:
            raise IntegrityError("oversize receipt")
        response = Response.model_validate(decode(raw))
        verify_reply(response, request, self.server, int(self.clock()), self.policy_hash)
        return response


@dataclass(frozen=True)
class Delivery:
    """Immutable bytes handed to a single privileged egress adapter."""
    method: str
    origin: str
    path: str
    body: bytes
    idempotency_key: str


def _validate_fields(data: dict[str, Any]):
    for name, value in data.items():
        if name == "quantity":
            if type(value) is not int or not 1 <= value <= 1000:
                raise ValueError("invalid quantity")
            continue
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise ValueError("invalid data")
        if any(unicodedata.category(c).startswith("C") for c in value):
            raise ValueError("control character in data")
        match name:
            case "email":
                valid = re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value)
            case "sku":
                valid = re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", value)
            case "display_name" | "shipping_address":
                valid = True
            case _:
                valid = False
        if not valid:
            raise ValueError("unsupported or invalid data field")


def payload(route: Route, data: dict[str, Any], payment: Payment | None) -> bytes:
    """Serialize exactly once. Control fields cannot be supplied through data."""
    if type(data) is not dict or not set(data) <= set(route.fields):
        raise ValueError("unexpected field")
    _validate_fields(data)
    if route.action == "read":
        if data or payment is not None:
            raise ValueError("reads must be bodyless")
        return b""
    if (route.action == "purchase") != (payment is not None):
        raise ValueError("payment shape mismatch")
    if payment and not {"sku", "quantity"} <= set(data):
        raise ValueError("missing cart details")
    value = {"data": data, "payment": payment.model_dump() if payment else None}
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def prepare(route: Route, proposal: Signed[Proposal], data: dict[str, Any],
            source: Source, excerpts: Iterable[str] = ()) -> tuple[Delivery, Evidence]:
    """Run in the trusted gateway. The model must never supply source or route policy."""
    p = proposal.body
    if (p.route, p.origin, p.path, p.action) != (route.id, route.origin, route.path, route.action):
        raise IntegrityError("operation differs from route")
    if type(data) is not dict:
        raise ValueError("expected a flat data object")
    snapshot = data.copy()
    raw = payload(route, snapshot, p.payment)
    if sha(raw) != p.payload_hash:
        raise IntegrityError("body changed after signing")
    evidence = Evidence(source=source, signals=prompt_injection.signals(excerpts),
                        fields=sorted(snapshot))
    delivery = Delivery("GET" if p.action == "read" else "POST", route.origin, route.path,
                        raw, p.payment.order_id if p.payment else p.operation_id)
    return delivery, evidence


def dispatch(client: Client, route: Route, proposal: Signed[Proposal], data: dict[str, Any],
             source: Source, approval: Signed[Approval] | None, send: Callable[[Delivery], Any],
             *, excerpts: Iterable[str] = ()):
    """The privileged callback is reached only after a fresh, bound permission."""
    proposal = Signed[Proposal].model_validate(decode(encode(proposal)))
    delivery, evidence = prepare(route, proposal, data, source, excerpts)
    result = client.issue(Execute(kind="execute", proposal=proposal, evidence=evidence,
                                  approval=approval))
    if int(client.clock()) >= result.exp:
        raise IntegrityError("expired before delivery")
    return send(delivery)


def deliver_https(delivery: Delivery, timeout: float = 5.0, *,
                  context: ssl.SSLContext | None = None) -> tuple[int, bytes]:
    """For dispatch callbacks only. Merchant must honor the idempotency key."""
    context = context or ssl.create_default_context()
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("certificate and hostname verification are required")
    connection = http.client.HTTPSConnection(urlsplit(delivery.origin).hostname, timeout=timeout,
                                             context=context)
    try:
        headers = {"Idempotency-Key": delivery.idempotency_key, "Accept": "application/json"}
        if delivery.body:
            headers["Content-Type"] = "application/json"
        connection.request(delivery.method, delivery.path, delivery.body or None, headers)
        result = connection.getresponse()
        if not 200 <= result.status < 300:
            raise IntegrityError("destination rejected delivery or outcome unknown")
        value = result.read(MAX_RESPONSE+1)
        if len(value) > MAX_RESPONSE:
            raise IntegrityError("oversize destination reply")
        return result.status, value
    finally:
        connection.close()
