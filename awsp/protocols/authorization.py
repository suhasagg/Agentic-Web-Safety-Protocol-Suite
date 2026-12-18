"""Intersect administrative permission, resource constraints and delegated scopes."""
from ..config import Principal, Registry, Route
from ..errors import require
from ..models import Grant, Proposal, Trust


def eligible(registry: Registry, route_id: str, grant: Grant, trust: Trust) -> Route:
    route = registry.routes.get(route_id)
    require(route is not None and route.origin == grant.origin, "route_denied")
    require(grant.purpose in route.purposes, "purpose_denied")
    require(trust.level >= route.minimum_level, "trust_insufficient")
    return route


def authorize(registry: Registry, agent: Principal, owner: str, grant: Grant,
              trust: Trust, p: Proposal) -> Route:
    require(agent.role == "agent" and agent.id == grant.agent and agent.owner == owner,
            "principal_mismatch")
    require(p.route in grant.routes and p.origin == grant.origin, "outside_grant")
    require(p.purpose == grant.purpose, "purpose_denied")
    route = eligible(registry, p.route, grant, trust)
    require((p.path, p.action) == (route.path, route.action), "route_mismatch")
    return route
