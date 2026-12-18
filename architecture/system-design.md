# System design and consistency model

## Deployment boundary

One AWSP deployment governs one audience. A reviewed policy contains the registry of public keys, owners, roles, named routes, legal field names, trust thresholds, spending ceilings and traffic limits. The signing service holds one separate Ed25519 service key. Neither the model nor the decision service needs a merchant payment credential.

```mermaid
flowchart TB
  subgraph Clients
    User[User device]
    Agent[Agent process]
    Page[Untrusted browser or tool content]
    Admin[Admin workstation]
  end
  subgraph Enforcement
    Host[Trusted host and provenance tracker]
    Gate[SDK and immutable delivery buffer]
    Adapter[Route-specific HTTPS adapter]
  end
  subgraph Service
    Ingress[Mutual TLS and ingress limits]
    API[Bounded ASGI decoder]
    Registry[Read-only policy snapshot]
    Decision[Decision engine]
    Store[(One writable state database)]
  end
  Page --> Host
  Agent -->|Signed proposal| Host
  Host --> Gate
  User -->|Signed approval| Gate
  User -->|Consent| Ingress
  Admin -->|Trust or revoke| Ingress
  Gate -->|Execute| Ingress
  Ingress --> API --> Decision
  Registry --> Decision
  Decision <-->|State transition| Store
  Decision -->|Signed receipt| Gate
  Gate -->|Verified allow| Adapter
  Adapter --> Origin[Approved HTTPS origin]
  Store --> Copy[Consistent snapshot]
  Copy --> Audit[Independent verification and limit simulation]
```

The gateway is a privileged component. It owns the real destination adapter, derives immutable bytes and captures provenance that page content cannot influence. A model with direct network access, the user's signing device, or gateway credentials can bypass parts of this design. Isolate these processes and restrict egress to the reviewed destinations. Use separate credentials per route where the destination requires them.

## Decision lifecycle

1. The ingress authenticates the transport, imposes a body limit and limits request volume. The ASGI layer streams at most 32 KiB into a buffer. It rejects duplicate JSON keys and invalid types without logging user input.
2. The service verifies the signed outer envelope against a local registry before opening a database transaction. This keeps invalid signatures away from the serialized path.
3. A worker takes the database serialization lock and samples time again. It checks the active policy, audience, service signer and clock high-water mark. Old workers refuse requests after a policy replacement.
4. The worker expires obsolete nonces, checks revocation, consumes the outer nonce and creates a savepoint. An outer authentication failure aborts the entire transaction.
5. For an execution, the worker verifies the proposal, loads the consent and attestation, intersects scopes, applies provenance and privacy checks, and verifies a detached approval for writes. The order of checks is explicit in [Engine._execute](../awsp/engine.py).
6. It checks the rolling counters and records the operation. A purchase additionally reserves a unique order ID and updates the grant's spending total. A denial rolls back to the savepoint. The spent amount, traffic and nested nonces revert together.
7. The worker signs and appends an audit record, advances the head pointer, signs the result and commits. An exception during audit, signing or commit prevents a permission from reaching the caller.
8. The gateway verifies the receipt against the exact request, configured service key and policy digest. It checks freshness again at dispatch. Only the approved buffer is sent to the fixed HTTPS endpoint.

## Persistent state

| Relation | Key | Lifecycle and purpose |
| --- | --- | --- |
| `metadata` | `name` | Schema and policy versions, audience, service key ID, audit head and last accepted clock reading. |
| `nonces` | `kid, nonce` | Replay defense. Entries expire with the signed frame. An expiry index limits collection work. |
| `trust` | `agent, origin` | Latest revision, issuer, key, policy hash and statement. A revision increase invalidates old delegations. |
| `grants` | `id` | Owner, issuer key, policy hash, exact body and mutable `spent`. The grant ID cannot be reused. |
| `revocations` | `target, identifier` | Permanent tombstones shared by workers. |
| `traffic` | `agent, operation` | Accepted operations and timestamps. Indexed by origin/time and agent/time. Also preserves operation uniqueness. |
| `orders` | `origin, order_id` | Durable reservation associated with one grant. Origin-wide uniqueness protects against reuse across grants. |
| `audit` | `seq` | Signed event and digest. Contiguous sequence numbers support independent verification. |

Database state is trusted for authorization. The audit chain detects modifications to recorded events when checked with a trusted service public key. It cannot reconstruct the entire registry, every original command or materialized database row. Keep externally held checkpoints, control-plane records and protected backups.

## Concurrency and capacity

SQLite takes `BEGIN IMMEDIATE` under WAL with full synchronization. The file and its WAL must remain on one host. PostgreSQL uses READ COMMITTED with a transaction-scoped advisory lock shared by every writer. A fresh connection is opened per command. There is no read replica in the authorization path.

One lock orders changes to grants, orders, revocations, traffic and the audit head. This makes an admission linearizable at its commit, at the cost of serializing writes per database. An additional worker can handle input validation while another commits. It cannot increase the maximum commit rate beyond the serialized section. If the serialized section averages 8 ms, its theoretical ceiling is about 125 decisions per second before queueing, network, and connection overhead. This hypothetical calculation illustrates the serialization limit.

Scale independent audiences into separate databases with separate keys and limits. A shared spending budget or merchant idempotency domain cannot be split without an external authority coordinating it. Run [the local benchmark](../benchmarks/decisions.py) and repeat with your actual persistence, TLS and concurrency before capacity planning. Retained operation and audit rows grow with admissions and decisions. At one million decisions per day, each additional 1 KiB per decision means about 0.95 GiB per day before indexes, WAL and backups.

## Failure semantics

| Condition | Behavior | Recovery |
| --- | --- | --- |
| Two requests compete for the last balance | The first committed reservation changes the balance observed by the next. | Show the remaining authorization. Seek a new grant if appropriate. |
| A rate check succeeds and the order fails | The savepoint removes the admission and reservation. | Review the signed reason. |
| A database lock times out | No signed permission is returned. | Investigate saturation before retrying. |
| Commit succeeds and the response is lost | A durable reservation may exist. | Correlate the signed command hash with audit history and inspect the order ledger. |
| Merchant times out | The delivery may or may not have completed. | Query the merchant with the same idempotency key. Never regenerate an order ID to force another charge. |
| Revocation races an operation | Whichever commits first determines the admission. | An already authorized delivery can still complete during the short receipt lifetime. |
| Service clock regresses | A worker refuses new decisions until time recovers. | Repair clock synchronization. Preserve the stored high-water mark. |
| Policy is replaced | Old readers fail readiness. Old trust and grants cannot authorize. | Roll out matching pins, issue new attestations and obtain new grants. |
| Audit head mismatches | Readiness and admission fail closed. | Preserve evidence, verify an offline snapshot and restore a reconciled history. |

## Transaction boundary

There is no atomic commit across AWSP and an arbitrary merchant. The service guarantees one admitted operation per agent and operation ID and one order reservation per origin and order ID in the current database. The receiver must honor its idempotency key for at least the service's retry and reconciliation horizon. A receipt records permission. Check settlement at the merchant. Failed downstream deliveries do not automatically free budget. This conservative choice prevents an uncertain timeout from restoring purchasing power while an earlier order might still settle.

## Verification map

[Protocol tests](../tests/test_protocols.py) exercise individual gates. [Storage tests](../tests/test_storage.py) race independent workers and inject a local audit write failure. [Boundary tests](../tests/test_boundary.py) verify ASGI handling, immutable delivery and receipt checks. [Interoperability tests](../tests/test_interop.py) check fixtures and bridge assumptions. [Review tests](../tests/test_review.py) cover user confirmation and offline replay.
