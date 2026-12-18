# Agent Accountability Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/accountability.py) · [State model](../../architecture/system-design.md)

## Evidence of a decision

Each authenticated command reaching business evaluation yields one signed event when the transaction commits. This includes policy denials, trust publications, grants, successful revocations and audit reads. A rejected outer identity or malformed packet never enters this history. Monitor those counts at ingress separately.

```mermaid
flowchart LR
   T[State changes or denial] --> H[Verify latest signed record]
   H --> E[Build event with previous digest]
   E --> S[Hash event and sign digest]
   S --> A[Append and update head]
   A --> C[Commit state and receipt]
   C --> P[Export pages to verifier]
   P --> O[Externally retained checkpoint]
```

## Record format and ordering

`seq` starts at 1. The genesis predecessor is 64 zero characters. The event includes the server timestamp, SHA-256 of the outer principal ID, hash of the complete signed command, active policy digest, command kind, outcome, reason code and predecessor digest. The outer actor for an execution is the gateway. Correlate the original signed command through its digest when investigating the agent or owner.

The signer hashes the canonical event and signs the raw digest using a domain prefix distinct from the response envelope. The database holds `seq, digest, record` and a separate head pointer. Each append verifies the previous head and its index before advancing. A signing or storage exception aborts the same transaction that held the budget and quota changes.

## Export and verification

An auditor signs `{"kind":"inspect","after":0,"limit":100}` to retrieve the earliest page. The service returns earlier records plus the new inspection receipt. Treat the first receipt's sequence minus one as the high-water mark for a finite export. Stop at that mark, even as new inspections append events. For each record verify the digest, signature, next sequence and previous hash. Authenticate the outer response against the command and pinned service key.

The [operator CLI](../../awsp/cli.py) can verify a complete offline snapshot against a previously stored `[sequence, digest]` anchor. Keep anchors in an independent, append-only system. A database administrator who truncates the log and rewrites the local head can otherwise hide tail loss. A compromised service signing key requires a separate incident response.

The log records authorization. For evidence of delivery or settlement, correlate merchant receipts in a separate protected store. Hashes of small identifier spaces are linkable. Limit access accordingly.

[Audit tests](../../tests/test_storage.py) exercise pagination, missing checkpoints, event modification, tail truncation and atomic rollback after an audit failure.
