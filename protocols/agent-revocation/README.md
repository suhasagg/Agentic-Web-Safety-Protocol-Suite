# Agent Revocation Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/revocation.py) · [State model](../../architecture/system-design.md)

## Stop new operations

A revocation records a permanent target in the same database used for authorization. There is no positive-result cache or asynchronous invalidation queue. Every new decision checks relevant revocations under the same serialization lock that protects the operation.

```mermaid
sequenceDiagram
   participant R as Owner or administrator
   participant S as AWSP service
   participant D as State store
   participant G as Gateway
   R->>S: Signed revoke
   S->>D: Verify authority and insert tombstone
   S->>D: Commit signed event
   S-->>R: Signed acceptance
   G->>S: Execute with an earlier proposal
   S->>D: Check principal, key, grant and issuers
   S-->>G: Reject any revoked dependency
```

## Authority and impact

| Target | Who may revoke | Effect on later decisions |
| --- | --- | --- |
| `grant` | Issuing owner or administrator | Stop use of that grant ID, including previously signed proposals. |
| `key` | Administrator | Reject direct signatures and dependencies issued under that key, including active grants or trust statements. |
| `principal` | Administrator | Disable all keys of that actor and any grant or trust statement requiring that issuer. |

`identifier` is the grant ID, key fingerprint or principal ID corresponding to the chosen target. The service checks that the target exists. It returns `grant_unavailable` for a missing or non-owned grant. A user attempting to disable another principal receives `role_denied`.

The unique key is `(target, identifier)`. Sending a new valid request for an already revoked target acknowledges the existing state without replacing its original timestamp. Replaying the same outer envelope is still rejected. A revoked gateway key fails outer authentication. A revoked nested dependency produces a signed denial such as `revoked_key`, `revoked_grant` or `revoked_principal`.

## Races and recovery

The database commit defines the cutover. A prior admission may still be in flight or dispatched during its remaining receipt lifetime, at most five seconds. A merchant might already have completed it. To stop in-flight deliveries immediately, isolate the gateway and use destination-specific cancellation controls.

A revoked identifier remains retired. Recover with a newly enrolled key or identity, publish new trust, and obtain fresh consent. To suspend a single agent–origin relationship use a new level-zero trust revision. Keep an independently managed administrator identity available for recovery.

[Revocation tests](../../tests/test_protocols.py) cover ownership, issuer cascades, direct gateway lockout and repeated requests. The [HTTP smoke test](../../tools/http_smoke.py) exercises a purchase followed by an owner revocation and rejection.
