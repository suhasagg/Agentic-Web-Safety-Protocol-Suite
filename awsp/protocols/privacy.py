"""Permit only fields classified at the enforcement point and authorized by both parties."""
from ..config import BLOCKED_FIELDS, Route
from ..errors import require
from ..models import Evidence, Grant, Proposal
from ..wire import sha


def check(evidence: Evidence, route: Route, grant: Grant, proposal: Proposal):
    fields = set(evidence.fields)
    require(not fields.intersection(BLOCKED_FIELDS), "restricted_data")
    require(fields <= set(grant.fields) and fields <= set(route.fields), "field_denied")
    if route.action == "purchase":
        require({"sku", "quantity"} <= fields, "missing_cart_fields")
    if route.action == "read":
        require(not fields and proposal.payload_hash == sha(b""), "read_body")
    else:
        require(proposal.payload_hash != sha(b""), "missing_payload")
