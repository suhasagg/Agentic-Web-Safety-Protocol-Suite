# Agent Consent Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/consent.py) · [State model](../../architecture/system-design.md)

## Two decisions by the owner

The owner first delegates a limited task, then reviews each proposed write. A grant may allow repeated reads during its lifetime. A purchase or submission still needs an exact, single-operation approval. The registered agent cannot manufacture a user signature.

```mermaid
sequenceDiagram
  participant U as Owner device
  participant D as Decision service
  participant G as Trusted gateway
  participant A as Agent
  U->>D: grant with scope, purpose, budget and expiry
  D-->>U: Signed acceptance
  A->>G: Signed proposal
  G->>U: Show proposal and actual delivery fields
  U->>U: Recompute payload and review operation
  U-->>G: Signed approval over proposal and evidence
  G->>D: Execute with both proofs
  D->>D: Verify ownership, freshness and binding
  D-->>G: Signed result
```

## Grant lifecycle

A grant names one agent, origin, trust revision, purpose, one to 64 routes, a set of permitted data fields, currency, per-order and cumulative limits, and an absolute expiry. Its ID is a random 128-bit value. The issuer must own the named agent. The registry, trust statement and route allowlists bound what can be delegated.

The expiry may be at most 24 hours ahead and cannot outlive the trust statement or issuing key. A grant without a purchase route sets both monetary limits to zero. A grant with a purchase route must permit the cart fields and satisfy the strictest selected purchase cap. The service stores the issuing key, user, policy hash, canonical body and initial spending total of zero. Reusing a grant ID fails with `grant_exists`. Replace a grant by revoking it and requesting a new approval for a fresh ID.

## Exact confirmation

The [offline reviewer](../../awsp/approval.py) verifies the proposal under the user's local policy, reconstructs the outgoing bytes and presents the actual fields, destination, amount in minor units, identity, purpose, source and expiry. The callback must explicitly return true. An expired proposal cannot be approved after a long review.

The owner signs `approve.binding` as defined in the [wire contract](../../specifications/README.md). The binding includes the entire signed proposal, gateway-observed source, signal list and ordered field labels. The decision service checks that the approval is at most 60 seconds long, is issued at or after the proposal and comes from the same owner. Changing any bound value requires a new review. Bodyless reads reject extraneous approvals.

## Failure and evidence

Missing, stale, mismatched or cross-user confirmations produce `approval_required`, `invalid_approval`, `approval_mismatch` or `approver_mismatch`. Expiration, a changed policy or trust revision, and issuer revocation independently stop further use. Keep the user's private key on a separate device and never auto-confirm a model's proposal.

See [offline review tests](../../tests/test_review.py) and [grant and approval cases](../../tests/test_protocols.py).
