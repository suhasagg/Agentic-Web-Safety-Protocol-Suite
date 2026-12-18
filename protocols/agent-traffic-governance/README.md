# Agent Traffic Governance Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/traffic.py) · [State model](../../architecture/system-design.md)

## Admission rule

The gateway needs to respect a website's aggregate allowance even when several agents or workers make decisions concurrently. AWSP counts admitted operations on the trusted server clock. The unit is an operation. It does not count bytes, response size, or TCP connections.

```mermaid
flowchart LR
  R[Eligible request] --> D{New agent and operation ID?}
  D -->|Yes| C[Count admissions in last 60 seconds]
  C --> L{Below all three limits?}
  L -->|Yes| I[Insert admission in transaction]
  I --> B[Check transaction budget]
  B -->|Pass| K[Commit admission]
  B -->|Fail| X[Roll back admission]
  D -->|No| N[Deny]
  L -->|No| N
```

## Windows and state

At integer Unix second `t`, count rows with `admitted > t - 60`. The serialized transaction and clock high-water mark ensure previously committed rows have timestamps at most `t`. The left endpoint is excluded. An operation admitted at second 100 leaves the window at second 160.

| Count | Limit source | Scope |
| --- | --- | --- |
| All requests by this agent | `policy.agent_rpm` | Shared across origins and key rotation |
| All requests to this origin | `policy.origin_rpm` | Shared across agents |
| This agent at this origin | `trust.rpm` | Current administrative attestation |

All three counts must be strictly less than their configured limit before insertion. Limits range from 1 through 100,000. The `traffic` table has a unique key on `agent, operation` and separate time indexes for agents and origins. Checking and inserting under one writer lock prevents concurrent over-admission.

## Example and recovery

If an origin accepts 100 operations per minute and a pair is limited to 3, that pair's fourth request is denied even if other agents have capacity. A new nonce cannot reuse a completed operation ID. A failed payment reservation removes the attempted traffic row through the shared savepoint.

`rate_limited` is a signed business denial. Back off with jitter and refresh expired proofs before any retry. `operation_used` means the logical operation was already admitted. Consult the order ledger before resubmitting. Assign separate transport limits at ingress for malformed or unauthenticated requests, which never reach this counter.

Time-window expiration does not remove operation history. Plan capacity for the deduplication ledger. [Offline simulation](../../awsp/analysis.py) can replay a lower per-agent RPM on a snapshot. It does not modify production limits. The [concurrent admission tests](../../tests/test_storage.py) exercise the window boundary and transaction rollback.
