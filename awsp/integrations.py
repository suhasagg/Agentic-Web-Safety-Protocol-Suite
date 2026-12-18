"""Narrow integration profiles. Trusted transports authenticate upstream evidence."""
from decimal import Decimal
from typing import Any

from .config import Route
from .errors import Denied, require
from .models import Payment
from .wire import sha


def mcp_call(message: dict, tools: dict[str, Route]) -> tuple[Route, dict]:
    """Bind an MCP tools/call to a locally configured route."""
    require(message.get("jsonrpc") == "2.0" and message.get("method") == "tools/call",
            "unsupported_rpc")
    params = message.get("params")
    require(type(params) is dict and set(params) == {"name", "arguments"}, "invalid_call")
    require(type(params["name"]) is str and params["name"] in tools
            and type(params["arguments"]) is dict, "unknown_tool")
    return tools[params["name"]], params["arguments"].copy()


def a2a_data(message: dict, routes: dict[str, Route]) -> tuple[Route, dict]:
    """One data part using A2A's JSON-RPC message/send profile."""
    require(message.get("jsonrpc") == "2.0" and message.get("method") == "message/send",
            "unsupported_rpc")
    params = message.get("params")
    require(type(params) is dict and type(params.get("message")) is dict, "invalid_message")
    parts = params["message"].get("parts")
    require(type(parts) is list and len(parts) == 1 and type(parts[0]) is dict
            and set(parts[0]) == {"kind", "data"} and parts[0]["kind"] == "data", "invalid_part")
    body = parts[0]["data"]
    require(type(body) is dict and set(body) == {"route", "fields"}
            and type(body["route"]) is str and body["route"] in routes
            and type(body["fields"]) is dict, "invalid_data")
    return routes[body["route"]], body["fields"].copy()


def require_oauth(introspection: dict[str, Any], *, audience: str, subject: str, issuer: str,
                  required_scope: str, now: int):
    """Consume a trusted RFC 7662 response using a strict local claim profile."""
    aud = introspection.get("aud")
    require(introspection.get("active") is True and introspection.get("iss") == issuer
            and introspection.get("sub") == subject and (aud == audience or aud == [audience])
            and type(introspection.get("exp")) is int and now < introspection["exp"]
            and type(introspection.get("scope")) is str
            and required_scope in introspection["scope"].split(), "oauth_denied")


def require_bot_identity(verified_key: bytes, authenticated_origin: str, pinned: dict[str, str]):
    """Map the raw public key returned by a trusted Web Bot Auth verifier."""
    require(len(verified_key) == 32 and pinned.get(authenticated_origin) == sha(verified_key),
            "bot_identity_denied")


def require_payment_mandate(verified: dict[str, Any], payment: Payment, *,
                            merchant: str, cart_hash: str, now: int, minor_digits: int):
    """Check a payment provider's verified, normalized AP2 mandate projection."""
    require(type(minor_digits) is int and 0 <= minor_digits <= 4, "invalid_currency_scale")
    value = verified.get("decimal_amount")
    if type(value) is not str or not 1 <= len(value) <= 20:
        raise Denied("invalid_amount")
    import re
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]{1,4})?", value) is not None, "invalid_amount")
    require(verified.get("merchant_origin") == merchant and verified.get("order_id") == payment.order_id
            and verified.get("cart_hash") == cart_hash and verified.get("currency") == payment.currency
            and type(verified.get("expires")) is int and now < verified["expires"]
            and Decimal(value).scaleb(minor_digits) == payment.amount, "mandate_mismatch")
