# Agent Authorization Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/authorization.py) · [State model](../../architecture/system-design.md)

## Resource model

Authorization asks whether this agent may perform this action at this exact destination for this purpose. An operator defines each named route. A user chooses a subset when signing a grant. The service resolves the route ID from its own policy on every execution. The gateway separately checks its local route and the service policy digest.

```mermaid
flowchart TD
    Policy[Registered route] --> Match[Match origin, path and action]
    Proposal[Signed proposal] --> Match
    Match --> Owner[Check owner and agent]
    Grant[Active grant] --> Owner
    Owner --> Scope[Match purpose and route membership]
    Trust[Current trust level] --> Scope
    Scope --> Next[Apply data and operation checks]
```

## Inputs and algorithm

| Constraint | Exact rule |
| --- | --- |
| Principal | The verified agent ID equals the grant's agent. Registry ownership equals the owner who signed the grant. |
| Scope | `proposal.route` must appear in `grant.routes`. Both origins must match the registered route. |
| Purpose | The proposed purpose equals the delegated purpose and is present in the route's configured purposes. |
| Destination | The literal path and action agree with the registered route. One origin and path pair identifies a single route. |
| Assurance | The active trust level meets the route minimum. Writes require at least level 2 and purchases require level 3. |

The profile accepts lowercase HTTPS DNS origins with no user information, port, path, fragment or query. Paths are slash-separated ASCII identifiers using letters, digits, underscores and hyphens. Percent encoding, dot segments, trailing slashes and wildcard paths are outside this profile. A read maps to GET. A submission or purchase maps to POST.

## Example and failure behavior

A grant for `catalog` at `https://merchant.example` allows a read of `/catalog` only if all later gates succeed. A request for `checkout` under the same origin still fails with `outside_grant`. A different path under `catalog` produces `route_mismatch`. A purpose outside the approved set produces `purpose_denied`. Missing or insufficient trust can stop the decision earlier.

Eligibility is checked at grant issuance and use. This module keeps no permission cache. It reads an immutable policy snapshot and records no state of its own. The final decision event includes the policy digest, and the SDK refuses results from a different policy.

Use [Permissions tests](../../tests/test_protocols.py) for route substitution, cross-owner, purpose and scope examples. [Boundary tests](../../tests/test_boundary.py) cover policy pinning at delivery.
