# Agentic Web Safety Protocol Suite

**AWSP/1** is a proposed set of ten protocols for deciding when an AI agent may read a web resource, submit data, or request a purchase. It includes a Python decision service, an enforcement SDK, message schemas, signed test vectors, and clients for Go and TypeScript.

A shopping agent has permission to spend ₹5,000. It requests a pair of shoes for ₹1,250. Who approved the exact cart? Can a merchant page change the shipping address? Can two workers spend the same remaining balance? AWSP makes those questions part of the request the gateway has to verify before sending anything.

**Status** — Experimental protocol and implementation, version 0.1.0. Treat this as security-sensitive infrastructure. Review the [trust boundaries](SECURITY.md), run the [deployment checks](architecture/operations.md), and test your own enforcement path before allowing real side effects. No standards body endorsement, independent security assessment, or payment processor certification is claimed.

[Run the demo](#run-the-demo) · [Protocol specifications](#the-ten-protocols) · [Wire format](specifications/README.md) · [Architecture](architecture/system-design.md) · [Deployment](architecture/operations.md) · [Integrations](integrations/README.md)

## Run the demo

Use CPython 3.12 from the repository root. The demo creates temporary identities and a local SQLite database. Its delivery callback records a simulated purchase in memory. It makes no merchant requests and moves no money.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m examples.demo
python -m unittest discover -v
python -m tools.http_smoke
```

The demo prints one allowed delivery, a replay denial, a revoked grant denial, and a verified six-event checkpoint. IDs and hashes change on each run. The HTTP smoke test starts a real Uvicorn listener on loopback, exercises signed commands, and shuts it down.

## Where enforcement happens

```mermaid
flowchart LR
    U[User signing device] -->|Grant and confirmation| G[Trusted gateway]
    A[Agent signing process] -->|Proposed action| G
    W[Page or tool output] -->|Untrusted data| G
    O[Trust administrator] -->|Signed trust or revocation| D[Decision service]
    G -->|Signed command| D
    P[Reviewed policy and public keys] --> D
    D <-->|Serialized decision| S[(State and audit log)]
    D -->|Signed receipt| G
    G -->|Allowed delivery only| M[Merchant or web API]
    S --> V[Independent audit verifier]
```

The gateway owns the outbound network capability. It checks the actual bytes and origin, derives the evidence, and verifies a fresh receipt before it calls an adapter. The agent cannot set its own trust level, choose a different destination through a redirect, or sign for the owner. These properties depend on isolating the gateway from the model and preventing direct egress around it.

The service evaluates every relevant rule inside one database transaction. A denial rolls back the attempted operation and records the decision. A failed commit yields no usable permission. The merchant operation happens separately and requires downstream idempotency.

## The ten protocols

Each design below links to its specification, message fields, algorithm, persistent state, failure handling, and test cases. The protocols share one signed envelope and decision history.

| Protocol | What it enforces | Implementation |
| --- | --- | --- |
| [Agent identity](protocols/agent-identity/README.md) | Verify an Ed25519 signature against an enrolled key, audience, lifetime, role, and unused nonce. | [identity.py](awsp/protocols/identity.py) |
| [Agent authorization](protocols/agent-authorization/README.md) | Match the signed action to a registered route, agent owner, purpose, and user grant. | [authorization.py](awsp/protocols/authorization.py) |
| [Agent consent](protocols/agent-consent/README.md) | Issue a time-bounded grant and confirm each write against the exact signed proposal and gateway evidence. | [consent.py](awsp/protocols/consent.py) |
| [Traffic governance](protocols/agent-traffic-governance/README.md) | Limit a rolling minute of admissions per agent, origin, and agent–origin pair. Deduplicate operation IDs. | [traffic.py](awsp/protocols/traffic.py) |
| [Agent trust](protocols/agent-trust/README.md) | Require a current, revisioned administrator attestation for the specific agent and origin. | [trust.py](awsp/protocols/trust.py) |
| [Transaction safety](protocols/agent-transaction-safety/README.md) | Enforce currency, per-order caps, cumulative budgets and order uniqueness in one commit. | [transactions.py](awsp/protocols/transactions.py) |
| [Data privacy](protocols/agent-data-privacy/README.md) | Minimize fields, exclude restricted data and bind the serialized body by digest. | [privacy.py](awsp/protocols/privacy.py) |
| [Prompt injection defense](protocols/agent-prompt-injection-defense/README.md) | Keep external content from authorizing writes and deny flagged or unclassified input. | [prompt_injection.py](awsp/protocols/prompt_injection.py) |
| [Accountability](protocols/agent-accountability/README.md) | Sign and link decisions, export bounded pages and verify continuity against an external checkpoint. | [accountability.py](awsp/protocols/accountability.py) |
| [Revocation](protocols/agent-revocation/README.md) | Stop new admissions using revoked grants, keys, or principals, including affected issuers. | [revocation.py](awsp/protocols/revocation.py) |

### A purchase from start to finish

```mermaid
sequenceDiagram
    participant T as Admin
    participant U as User device
    participant A as Agent
    participant G as Gateway
    participant D as AWSP service
    participant S as State database
    participant M as Merchant
    T->>D: trust for agent and merchant, revision 1
    U->>D: grant for checkout, INR 500000 minor units
    A->>G: propose order with exact body hash
    G->>U: Present proposal, data and observed source
    U->>G: approve hash of proposal and evidence
    G->>D: execute signed by gateway
    D->>S: Lock and validate current state
    alt Eligible and within budget
        D->>S: Record admission, reserve 125000 and append event
        S-->>D: Commit
        D-->>G: Signed allow, valid at most five seconds
        G->>M: POST exact bytes with order idempotency key
    else Rejected by a rule
        D->>S: Roll back operation, commit denial and outer nonce
        D-->>G: Signed denial with reason
    end
```

For INR, ₹5,000 is represented as `500000` paise. A ₹1,250 authorization leaves `375000` available under that grant. Changing the amount, order ID, delivery data, origin, purpose, or source requires a new matching confirmation. An external timeout leaves the reservation intact while the operator checks merchant status.

## API and clients

Send `application/json` to `POST /v1/commands`. The [command schema](specifications/command.schema.json) defines the five top-level bodies. `propose` and `approve` are nested, independently signed messages. A successful HTTP exchange may still carry a denial. Verify the [result](specifications/result.schema.json) and check its outcome.

| Command | Signer | Accepted effect |
| --- | --- | --- |
| `trust` | Administrator | Publish the next origin-specific trust revision |
| `grant` | User who owns the agent | Create an immutable grant with a fresh ID |
| `execute` | Gateway | Check the proposed operation and consume the applicable limits |
| `revoke` | Administrator or authorized owner | Record a permanent denial for the target |
| `inspect` | Auditor | Return up to 100 earlier signed event records |

Use the [Python SDK](awsp/sdk.py) at the enforcement boundary. The following is the dispatch call after enrollment, grant issuance and independent user review. `route` comes from local configuration. The trusted host supplies `observed_source` and `excerpts`.

```python
from awsp.sdk import dispatch, deliver_https

status, response_body = dispatch(
    gateway_client, route, signed_proposal, approved_fields,
    observed_source, signed_approval, deliver_https, excerpts=excerpts,
)
```

For a working example with all inputs and a safe callback, see [examples/demo.py](examples/demo.py). For irreversible operations, construct user confirmations on a separate device with [review](awsp/approval.py) or the [approval CLI](architecture/operations.md#review-a-write). A gateway that can sign for the user defeats separation of duties.

The [Go](sdks/go) and [TypeScript](sdks/typescript) packages sign requests and verify service replies. The [browser host](awsp/browser.py) handles explicit public reads. The [integration profiles](integrations/README.md) map MCP and A2A messages and check verified evidence from OAuth, Web Bot Auth and AP2 implementations. Applications supply the upstream authentication and payment infrastructure.

## Operating model

- **SQLite** uses a local WAL database with serialized writes. Use one host and durable local storage.
- **PostgreSQL** uses a transaction-scoped advisory lock. Workers sharing one database observe the same order of decisions. One audience has one serialization point.
- **Health** is exposed through `GET /livez` and `GET /readyz`. Keep health endpoints private. The [Compose deployment](deploy/compose.yaml) binds loopback. The [NGINX configuration](deploy/nginx.conf) demonstrates a mutual TLS ingress.
- **Policy changes** require a higher revision. Old workers fail readiness and old grants and attestations stop working. Reissue them deliberately.
- **Feedback** is offline. [Traffic simulation](awsp/analysis.py) reports how many previously admitted operations a candidate ceiling would exclude. It cannot grant permissions or change deployed policies.

See the [system design](architecture/system-design.md) for the data model, consistency guarantees and failure scenarios, and the [operations guide](architecture/operations.md) for keys, backups, runtime configuration and rollout checks.

## Reproduce the checks

The [validation record](architecture/validation.md) lists completed checks, concurrency results and remaining deployment tests.

```bash
python -m tools.export_spec --check
python -m unittest discover -v
python -m tools.http_smoke
node --test sdks/typescript/index.test.ts
(cd sdks/go && go test -race ./...)
python -m benchmarks.decisions --count 100
```

Node 24+ runs the TypeScript fixtures directly. Go 1.23+ uses the standard library. To repeat the suite against an isolated PostgreSQL test database, install `requirements-postgres.txt` and set `AWSP_TEST_POSTGRES` as described in [operations](architecture/operations.md). CI configuration is in [ci.yml](.github/workflows/ci.yml). The [public conformance vector](specifications/conformance.json) uses deterministic test-only keys.

## Scope and limits

AWSP/1 covers registered HTTPS routes with exact paths, bodyless reads, structured submissions, and single-order purchases. It does not secure arbitrary browser clicks or shell access. It does not settle payments, roll back a merchant operation, certify that a user understood a prompt, or detect every malicious instruction. A signed admission proves a decision at a particular time. Deployment review must cover the signers, user interface, destination, network boundary and operational recovery.

The code and tests were developed with AI assistance. See [SECURITY.md](SECURITY.md) for assumptions and responsible reporting.
