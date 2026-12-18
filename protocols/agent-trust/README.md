# Agent Trust Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/trust.py) · [State model](../../architecture/system-design.md)

## What the administrator attests

An administrator states the maximum trust level and request rate for one enrolled agent interacting with one configured HTTPS origin. The assertion is an explicit operator judgment. It does not certify that a merchant is legitimate, that the model is accurate, or that the owner approved a purchase.

```mermaid
stateDiagram-v2
    [*] --> Missing
    Missing --> Active: First positive revision
    Active --> Active: Next revision with positive level
    Active --> Suspended: Next revision with level zero
    Active --> Expired: Lifetime ends
    Active --> Invalid: Issuer revoked or policy changed
    Expired --> Active: Next reviewed revision
    Suspended --> Active: Next reviewed revision
    Invalid --> Active: Authorized replacement
```

## Administrative message

`trust` contains `agent`, `origin`, `revision`, `level`, `rpm` and `until`. Only an active admin may sign it. The agent must exist, have the agent role and remain active. At least one registered route must use the exact origin. The expiry must be in the future and no more than 30 days away. It must also fit the issuing key’s validity window.

| Level | Effect in this implementation |
| --- | --- |
| 0 | Suspend use of the pair. No grant can authorize it. |
| 1 | Eligible for approved reads whose route threshold is 1. |
| 2 | Eligible for submissions and lower-threshold reads. |
| 3 | Eligible for purchase routes in addition to lower-threshold routes. |

A level only satisfies the assurance gate. Every other protocol still applies.

## State, rotation and failures

The key is `(agent, origin)`. The first revision is 1. Each replacement increments it exactly once under lock. A concurrent or stale publication receives `trust_revision`. The new row retains the issuing principal and key, current policy digest and canonical statement.

Each execution loads the latest row and checks issuer activity, policy equality, revision, expiry and level. When a revision changes, existing grants stop working, even after a level increase. Reissue grants against the new revision with fresh owner consent. A level-zero revision is useful for stopping one relationship without revoking the agent everywhere.

`trust_missing` indicates no statement. `trust_changed` indicates an older grant. `trust_inactive` means suspended or expired. `trust_insufficient` means the route needs stronger assurance. An inactive or revoked signing key can also invalidate the attestation.

The [identity and trust suite](../../tests/test_protocols.py) exercises missing assertions, expiry bounds, role checks, trust changes and insufficient levels.
