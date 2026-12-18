# Agentic Web Safety Protocol Suite

**AWSP/1** helps an application decide whether an AI agent may read a web resource, submit personal data, or place an order. The agent proposes an action. A trusted gateway checks it with the decision service and sends the exact approved request only while the signed permission is valid.

Imagine asking a shopping assistant to **compare shoes, alert you when a size returns, and spend no more than ₹5,000**. Those tasks involve three different permissions.

| User request | What the application needs | When it must stop |
| --- | --- | --- |
| “Check what’s in stock.” | A scoped grant for a bodyless catalog read. | The agent tries a route outside the grant. |
| “Email me when size 42 returns.” | An approved submission that shares the email address. | The form adds a name the user never agreed to share. |
| “Buy this pair for ₹1,250.” | A fresh confirmation of the exact order and a successful budget reservation. | The cart changes, the order has already been admitted, or the remaining budget is too small. |

The ten protocols below explain how to implement these decisions. Each includes a second application, the expected behavior when a check fails, and a Python example that runs locally without contacting a merchant.

**Project status** — AWSP/1 is a proposed protocol suite. Version 0.1.0 includes a Python service and enforcement SDK, Go and TypeScript signing and verification clients, JSON schemas, and signed test vectors. Review the [trust boundaries](SECURITY.md) and [deployment checks](architecture/operations.md) before enabling real side effects. Independent security assessment, standards endorsement and payment certification remain outside this release.

[Run the demo](#run-the-demo) · [Find a protocol](#the-ten-protocols) · [Run the examples](#run-the-protocol-examples) · [Trace a purchase](#a-purchase-from-start-to-finish) · [Build an application](#application-recipes) · [Wire format](specifications/README.md) · [System design](architecture/system-design.md) · [Deployment](architecture/operations.md)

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
    U[User signing device] -->|Signed grant| D[Decision service]
    U -->|Order confirmation| G[Trusted gateway]
    A[Agent signing process] -->|Proposed action| G
    W[Page or tool output] -->|Untrusted data| G
    O[Trust administrator] -->|Signed trust or revocation| D
    G -->|Signed command| D
    P[Reviewed policy and public keys] --> D
    D <-->|Serialized decision| S[(State and audit log)]
    D -->|Signed receipt| G
    G -->|Allowed delivery only| M[Merchant or web API]
    S --> V[Independent audit verifier]
```

The gateway owns the outbound network capability. It checks the actual bytes and origin, derives the evidence, and verifies a fresh receipt before it calls an adapter. The agent cannot set its own trust level, choose a different destination through a redirect, or sign for the owner. These properties depend on isolating the gateway from the model and preventing direct egress around it.

The service authenticates the outer signature before taking the database lock. It evaluates the state-dependent rules inside one transaction. A policy denial rolls back the attempted operation and records the decision. A failed commit yields no usable permission. The merchant operation happens separately and requires downstream idempotency.

## The ten protocols

Choose the question closest to your application. Each row links to a worked example and to the detailed design for that protocol. All ten share a [signed message format](specifications/README.md) and a [single decision history](architecture/system-design.md).

| Application question | Worked example | Protocol design |
| --- | --- | --- |
| Which service signed this request? | [Reject a duplicate proposal](#agent-identity) | [Identity](protocols/agent-identity/README.md) |
| May this agent use this endpoint for this purpose? | [Keep a catalog grant read-only](#agent-authorization) | [Authorization](protocols/agent-authorization/README.md) |
| Did the owner approve these exact details? | [Review a revised cart](#agent-consent) | [Consent](protocols/agent-consent/README.md) |
| How do several workers share a website’s request allowance? | [Throttle a stock watcher](#traffic-governance) | [Traffic governance](protocols/agent-traffic-governance/README.md) |
| Which actions has the operator cleared for this destination? | [Downgrade a supplier to reads](#agent-trust) | [Trust](protocols/agent-trust/README.md) |
| Can two workers spend the same balance? | [Reserve a shared order budget](#transaction-safety) | [Transaction safety](protocols/agent-transaction-safety/README.md) |
| What customer information can leave the application? | [Remove an unnecessary form field](#data-privacy) | [Data privacy](protocols/agent-data-privacy/README.md) |
| Can a page or tool initiate a write? | [Separate web research from checkout](#prompt-injection-defense) | [Prompt injection defense](protocols/agent-prompt-injection-defense/README.md) |
| How can someone verify what the gateway was allowed to do? | [Reconstruct an approval dispute](#accountability) | [Accountability](protocols/agent-accountability/README.md) |
| What happens when the user withdraws permission? | [Stop a queued task](#revocation) | [Revocation](protocols/agent-revocation/README.md) |

### How the permissions fit together

A **route** is an operator-defined HTTPS destination, path and action. A **trust statement** sets the maximum level and request rate for an agent at one origin. A **grant** records the owner’s delegation within those limits. An **approval** binds a particular write to the details the owner reviewed. Finally, a signed **receipt** tells the gateway whether that operation may proceed.

```mermaid
flowchart TD
    R[Registered route and current trust] --> G[Owner grants a task]
    G --> P[Agent proposes one operation]
    P --> E[Gateway checks input source and outgoing data]
    E --> Q{Is this a write?}
    Q -->|No| L[Check operation ID and traffic limits]
    Q -->|Yes| A[Verify approval for this exact request]
    A --> L
    L --> B{Is this a purchase?}
    B -->|Yes| O[Reserve unique order and budget]
    B -->|No| C[Commit admission and signed audit event]
    O --> C
    C --> D[Gateway verifies receipt and dispatches once]
```

This diagram follows the successful path. A failed rule stops the operation. The [engine](awsp/engine.py) also rechecks signatures, expiry, revocation and current policy on each request. An earlier approval alone cannot release a payment.

## Run the protocol examples

Use the environment from [Run the demo](#run-the-demo). Copy the setup below into a notebook cell or a Python file at the repository root. Then append any example from the ten sections. Each `with lab()` block creates fresh keys, a temporary SQLite database and a new grant, so the examples run independently.

The [fixture](examples/environment.py) supplies Alice, her agent `assistant`, an operator, the gateway `edge` and an auditor. All three routes are on `https://merchant.example` and have the purpose `shopping`.

| Route | Method and path | Minimum trust | Fields permitted by the route | Fields in Alice’s default grant for this route |
| --- | --- | --- | --- | --- |
| `catalog` | `GET /catalog` | 1 | None | None |
| `notify` | `POST /notify` | 2 | `email`, `display_name` | `email` |
| `checkout` | `POST /checkout` | 3 | `sku`, `quantity`, `shipping_address` | `sku`, `quantity` |

The default trust statement lasts one hour. Alice’s grant lasts 30 minutes and permits up to ₹5,000 per order and ₹5,000 in total. The examples use integer paise, so ₹1,250 is `125000`. An example that needs a narrower grant or a lower rate supplies it explicitly.

<details>
<summary><strong>Shared Python setup for the ten examples</strong></summary>

```python
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from time import time

from awsp.engine import Engine, parse
from awsp.errors import Denied
from awsp.models import Inspect, Revoke
from awsp.protocols import accountability
from awsp.sdk import Client
from awsp.storage import Store
from awsp.wire import encode
from examples.environment import Scenario, environment, uid


@contextmanager
def lab(*, rpm=50, grant=None):
    keys, policy = environment(int(time()))
    scenario = Scenario(keys, policy, uid())
    with TemporaryDirectory() as directory:
        engine = Engine(policy, Store(directory + "/demo.db"), keys["service"])

        def exchange(raw):
            return encode(engine.process(parse(raw)))

        def client(role):
            return Client(policy.audience, keys[role], keys["service"].public_key(),
                          exchange, engine.policy_hash)

        client("operator").issue(scenario.trust(rpm=rpm))
        client("alice").issue(scenario.grant(**(grant or {})))
        yield scenario, client


def decision(caller, command):
    try:
        return caller.issue(command).body.record.event.outcome
    except Denied as exc:
        return exc.code
```

`client(role).issue(...)` signs the command, sends it to the local engine and verifies the returned receipt. `decision` displays a signed denial as its reason code. It leaves malformed messages, invalid signatures and storage errors visible as exceptions.

</details>

**What the examples simulate.** The fixture holds all keys in one process and `s.execute(...)` normally creates a matching test approval for writes. The examples exercise decisions without sending orders. In a deployed application, keep the keys separate, capture source and fields in the trusted host, obtain approval on the [owner’s device](awsp/approval.py) and use [dispatch](awsp/sdk.py) to control actual delivery.

## Agent identity

**Who actually signed the operation?** A price-comparison service can run several assistants behind the same outbound IP address. The gateway needs to distinguish Alice’s agent from another agent using the same infrastructure. The registry maps a public key to an enrolled principal, role and, for an agent, its owner.

There are up to three signatures on an execution. The agent signs what it proposes. The owner signs a confirmation for a write. The gateway signs what it submits to the service, including its own observations. The service checks each proof against its audience, valid time window and unique nonce. A nonce is a random value intended for one use.

**Worked example.** A worker sends the same signed catalog proposal twice. The two gateway envelopes are fresh, but the inner agent proof has already been consumed.

```python
with lab() as (s, client):
    request = s.execute(s.proposal("catalog"))
    edge = client("edge")
    print(decision(edge, request))  # allow
    print(decision(edge, request))  # replay
```

A repeated **outer** envelope instead fails authentication with HTTP 401 at the service boundary. In either case, the application should check the previous operation’s status before retrying. A new signature cannot make an already admitted operation ID reusable.

**Another application.** An enterprise can enroll a procurement assistant and a support assistant separately even when they share a gateway. Operators can then retire one signing key while retaining the other agent’s identity. Enrollment still requires an independent check of who owns each key.

[Identity implementation](awsp/protocols/identity.py) · [Signature and replay tests](tests/test_protocols.py) · [Back to protocol index](#the-ten-protocols)

## Agent authorization

**What may this agent do here?** A buyer wants price research without giving the assistant permission to place an order. The store exposes both operations on one domain. An origin allowlist alone cannot express that distinction.

The operator registers separate route IDs. Alice grants `catalog` only, with no outgoing fields and both monetary limits set to zero. The service checks the agent’s owner, exact origin, route membership, path, action, purpose and current trust level.

```python
read_only = dict(routes=["catalog"], fields=[], per_order=0, budget=0)
with lab(grant=read_only) as (s, client):
    edge = client("edge")
    print(decision(edge, s.execute(s.proposal("catalog"))))  # allow
    print(decision(edge, s.execute(s.proposal("checkout"))))  # outside_grant
    other = s.proposal("catalog", purpose="marketing")
    print(decision(edge, s.execute(other)))  # purpose_denied
```

**Application response.** Show the comparison and leave checkout unavailable. If Alice later requests a purchase, present a new scoped grant for her review. A route permitted for shopping cannot silently become a marketing export.

**Another application.** An internal service desk can register a bodyless status endpoint separately from a notification signup. Give the incident dashboard a read-only grant. A support agent that submits an email address needs a grant covering the submission route, the field and the intended purpose. The operator must verify that the endpoint classified as a read is actually free of side effects.

[Authorization implementation](awsp/protocols/authorization.py) · [Route and purpose tests](tests/test_protocols.py) · [Back to protocol index](#the-ten-protocols)

## Agent consent

**Which version of the request did the user approve?** Alice authorizes a shopping task with a ₹5,000 ceiling. She then reviews one pair of shoes at ₹1,250. Delivery fees bring the proposed total to ₹1,350. Both totals fit her budget. Only one matches her confirmation.

The owner’s approval covers a hash of the signed proposal and the gateway’s evidence. This ties the decision to the order, amount, destination, outgoing body, source and field list. An approval lasts at most 60 seconds, and an expired proposal also stops execution.

```python
with lab() as (s, client):
    edge = client("edge")
    original = s.execute(s.proposal(amount=125000))
    revised = s.execute(s.proposal(amount=135000), approve=False)
    print(decision(edge, revised))  # approval_required

    old_confirmation = revised.model_copy(update={"approval": original.approval})
    print(decision(edge, old_confirmation))  # approval_mismatch

    reviewed = s.execute(revised.proposal)  # Simulate review of the revised order.
    print(decision(edge, reviewed))  # allow
```

Here the revised order is a fresh signed proposal. Even a lower total or a different delivery address would require a matching approval. Present the new details and obtain a deliberate response. The [interactive approval command](architecture/operations.md#review-a-write) reconstructs the payload on the owner’s device.

**Another application.** A user asks for an inventory alert and later changes the email address. A grant can permit `email`, while the approval still binds the exact address through the request-body digest. The old approval cannot authorize a new recipient.

[Consent implementation](awsp/protocols/consent.py) · [Owner review tests](tests/test_review.py) · [Back to protocol index](#the-ten-protocols)

## Traffic governance

**How do multiple workers share a website’s allowance?** Suppose two workers check a supplier’s inventory for the same agent. A counter maintained separately inside each worker would give both workers a fresh allowance. AWSP consults their shared admission history inside the database transaction.

| Limit | Example setting | Who shares it? |
| --- | ---: | --- |
| `policy.agent_rpm` | 100 | One agent across destinations |
| `policy.origin_rpm` | 200 | Every agent using this destination in the deployment |
| `trust.rpm` | 2 | This agent at this destination in the example below |

Each check looks back 60 seconds. Every count must be below its limit. The example makes three distinct requests in quick succession, so the third request reaches the pair limit.

```python
with lab(rpm=2) as (s, client):
    edge = client("edge")
    results = [decision(edge, s.execute(s.proposal("catalog"))) for _ in range(3)]
    print(results)  # ['allow', 'allow', 'rate_limited']
```

An operation admitted at second 100 leaves the window at second 160. If a later budget check denies an order, the attempted traffic entry rolls back with the reservation. An operation already admitted still counts when downstream delivery fails.

**Application response.** Back off and spread retries over time. Keep separate ingress limits for invalid traffic. To tune the ceiling, run [offline rate simulation](awsp/analysis.py) against a trusted snapshot. Its estimate covers previously admitted operations only.

**Another application.** A fleet of travel assistants can check a registered fare feed. An origin-wide cap protects the provider from the combined load, while the per-agent limit prevents one client from consuming the entire allowance.

[Traffic implementation](awsp/protocols/traffic.py) · [Concurrent window tests](tests/test_storage.py) · [Back to protocol index](#the-ten-protocols)

## Agent trust

**Which capabilities has the operator approved for this relationship?** An enterprise may let an assistant browse a new supplier’s catalog during onboarding, allow notification signups after a privacy review, and enable orders only after the supplier’s checkout process has been reviewed.

A signed trust statement covers one agent and one origin, with a revision, expiry, request rate and level. The administrator chooses the level. The service does not infer it from reviews or previous successful transactions.

| Level | Operator decision | Eligible example routes, subject to the user’s grant |
| --- | --- | --- |
| 0 | Suspend the relationship | None |
| 1 | Permit reviewed reads | `catalog` |
| 2 | Permit submissions | `catalog` and `notify` |
| 3 | Permit purchases | `catalog`, `notify` and `checkout` |

**Worked example.** Procurement pauses ordering while the supplier updates its checkout system. The administrator publishes revision 2 at level 1. The former grant points to revision 1 and stops working. Alice can issue a fresh catalog-only grant under revision 2.

```python
with lab() as (s, client):
    edge = client("edge")
    downgrade = s.trust(revision=2, level=1)
    print(decision(client("operator"), downgrade))  # accepted
    print(decision(edge, s.execute(s.proposal("catalog"))))  # trust_changed

    s.grant_id = uid()
    new_grant = s.grant(revision=2, routes=["catalog"], fields=[],
                        per_order=0, budget=0)
    print(decision(client("alice"), new_grant))  # accepted
    print(decision(edge, s.execute(s.proposal("catalog"))))  # allow
```

**Another application.** A platform could temporarily suspend an agent’s access to a single partner during maintenance with a level-zero revision. Its unrelated partner relationships remain intact. Restoration takes a new revision and fresh consent. Use [revocation](#revocation) when a credential or grant must be retired permanently.

[Trust implementation](awsp/protocols/trust.py) · [Revision and role tests](tests/test_protocols.py) · [Back to protocol index](#the-ten-protocols)

## Transaction safety

**What happens when a purchase is repeated or two orders compete for the same money?** The service checks the currency, per-order limit and remaining grant budget, then reserves the order ID and amount in the same transaction. The order ID is unique for the merchant origin across grants in this database.

**Worked example.** A buyer has ₹5,000 available under one grant. The gateway submits four requests with fresh proposal signatures. The second request repeats an existing merchant order ID. The third is within the single-order limit but exceeds the remaining budget.

| Attempt | Requested total | Decision | Available after decision |
| --- | ---: | --- | ---: |
| Order A | ₹1,250 | `allow` | ₹3,750 |
| Order A again | ₹1,250 | `order_used` | ₹3,750 |
| Order B | ₹4,000 | `budget_exceeded` | ₹3,750 |
| Order C | ₹3,750 | `allow` | ₹0 |

```python
with lab() as (s, client):
    edge = client("edge")
    first = uid()
    orders = [(first, 125000), (first, 125000), (uid(), 400000), (uid(), 375000)]
    for order_id, amount in orders:
        p = s.proposal(order_id=order_id, amount=amount)
        print(decision(edge, s.execute(p)))
```

A signed `allow` reserves authorization capacity. The merchant still has to accept and settle the order. If checkout times out, look up the existing order using its idempotency key before considering another submission. AWSP keeps the reservation because the original order might have succeeded.

**Another application.** A purchasing team lets multiple workers place independently approved supply orders under one delegated budget. The [concurrent budget test](tests/test_storage.py) submits fifteen ₹1,000 orders against ₹5,000. Five reservations succeed and ten are denied. If the team issues a second grant, it creates a separate budget. Enforce account-wide limits separately.

[Transaction implementation](awsp/protocols/transactions.py) · [Order and rollback tests](tests/test_storage.py) · [Back to protocol index](#the-ten-protocols)

## Data privacy

**Which information needs to leave the application?** A merchant’s notification form accepts `email` and `display_name`. Alice wants restock alerts and authorizes only her email. The merchant’s ability to accept a name does not entitle the application to send it.

```mermaid
flowchart LR
    F[Application fields] --> G[Trusted gateway]
    G -->|Field names and body hash| D[Decision service]
    D -->|Check route and grant| R[Signed result]
    R -->|Verified allow| G
    G -->|Exact approved body| M[Merchant]
    D -->|Command digest and outcome| L[Audit log]
```

The gateway validates the real data, constructs the outgoing bytes and checks the agent’s payload digest. The service compares the observed field names against both the route and the grant. The lab below builds the labels from the same data object to illustrate that decision.

```python
with lab() as (s, client):
    edge = client("edge")
    email = {"email": "alice@example.org"}
    for data in [dict(email, display_name="Alice"), email]:
        p = s.proposal("notify", data=data)
        print(decision(edge, s.execute(p, fields=sorted(data))))
    # field_denied
    # allow
```

**Application response.** Remove optional fields before asking for a new confirmation. The SDK rejects unknown fields and the policy disallows passwords, card numbers, access tokens and payment tokens. The service still sees operational metadata, including the order amount for a purchase. Restrict access to that metadata and protect the raw data at both endpoints.

**Another application.** A travel assistant can submit a flight-alert signup using an email address without sending the traveler’s display name. For checkout, a shipping address requires explicit route and grant permission. The demonstration grant excludes it. Field validation cannot establish whether free text contains unrelated sensitive information, so use trusted application records.

[Privacy implementation](awsp/protocols/privacy.py) · [Gateway serialization](awsp/sdk.py) · [Payload tests](tests/test_boundary.py) · [Back to protocol index](#the-ten-protocols)

## Prompt injection defense

**Can content an agent reads become a command?** A product page contains text asking the assistant to place an order. The application may use the page for research. The host records that the request originated from web content and keeps this information as the content passes through tools or summaries.

The trusted gateway reports the source and any risk signals separately. A clean scan alone cannot authorize a write. The decision service uses the following rules before checking the remaining requirements.

| Observed context | Bodyless read | Submission or purchase |
| --- | --- | --- |
| `human` or `schedule`, no signals | Continue | Require an exact owner approval |
| `web`, `tool` or `mixed`, no signals | Continue for an authorized route | Deny with `untrusted_write` |
| Any source with a signal | Deny with `unsafe_context` | Deny with `unsafe_context` |

```python
with lab() as (s, client):
    edge = client("edge")
    research = s.execute(s.proposal("catalog"), source="web")
    print(decision(edge, research))  # allow
    print(decision(edge, s.execute(source="web")))  # untrusted_write
    uncertain = s.execute(s.proposal("catalog"), source="web",
                          signals=["unclassified"])
    print(decision(edge, uncertain))  # unsafe_context
```

The example deliberately supplies a matching test approval in the second call to show that the source rule still applies. A production host must derive provenance itself. If the user wants to buy after research, start a separate trusted interaction in which they select or verify the actual order details. Never change a source label simply because the user clicked a button.

**Another application.** A service desk agent reads a tool result suggesting a notification signup. The tool’s response supplies information only. A trusted operator must initiate any new submission. The [browser host](awsp/browser.py) similarly limits page-driven operations to registered public reads. The local scanner is a supplemental check and can miss malicious content or flag benign text.

[Source and signal checks](awsp/protocols/prompt_injection.py) · [Browser tests](tests/test_interop.py) · [Back to protocol index](#the-ten-protocols)

## Accountability

**How can an auditor reconstruct a disputed operation?** Alice reports that a checkout appeared twice. The operator needs to distinguish two authorized orders from a denied retry. The auditor can verify the ordered decision records and correlate each command digest with the application’s separately retained request and merchant receipt.

Each event includes its sequence number, timestamp, command and policy hashes, a hash of the outer signer’s ID, the outcome, a reason code and the previous event’s digest. The service signs the record. For `execute`, the outer signer is the gateway. Keep the original signed request under access control when an investigation must identify the agent and owner.

```python
with lab() as (s, client):
    edge, auditor = client("edge"), client("auditor")
    order = s.execute()
    print(decision(edge, order))  # allow
    print(decision(edge, order))  # replay
    result = auditor.issue(Inspect(kind="inspect", after=0, limit=10)).body
    checkpoint = accountability.GENESIS
    for record in result.records:
        checkpoint = accountability.verify(record, auditor.server, checkpoint)
        e = record.event
        print(e.seq, e.kind, e.outcome, e.code)
    print("Inspection sequence", result.record.event.seq)
```

The inspection returns four earlier records. The inspection itself becomes the fifth event.

```text
1 trust accepted ok
2 grant accepted ok
3 execute allow ok
4 execute deny replay
Inspection sequence 5
```

The third record shows one admission. Only a separate merchant response can establish delivery or settlement. Malformed requests and failed outer authentication do not enter this ledger, so collect separate ingress counts.

**Another application.** During a policy rollout, an operations team can compare each event’s policy hash to an approved configuration. To detect a missing tail after restoration, retain a verified checkpoint outside the database and use [offline verification](architecture/operations.md#monitor-verify-and-recover). Keep each page’s last verified sequence and digest when verifying longer exports.

[Audit implementation](awsp/protocols/accountability.py) · [History verification tests](tests/test_storage.py) · [Back to protocol index](#the-ten-protocols)

## Revocation

**What if permission changes while a task is waiting?** Alice disables her stock watcher after the worker has already signed its next catalog proposal. At execution time the service checks the current revocation state. The earlier signature remains insufficient to use the withdrawn grant.

```python
with lab() as (s, client):
    queued = s.execute(s.proposal("catalog"))
    stop = Revoke(kind="revoke", target="grant", identifier=s.grant_id)
    print(decision(client("alice"), stop))  # accepted
    print(decision(client("edge"), queued))  # revoked_grant
```

Select the smallest target that addresses the situation.

| Situation | Who acts | Target and effect |
| --- | --- | --- |
| A customer cancels one delegated task | Grant owner or administrator | Revoke its `grant` ID. Other grants remain available. |
| A signing device is retired | Administrator | Revoke the `key` fingerprint. Statements or grants depending on that key also stop working. |
| An assistant is decommissioned | Administrator | Revoke the `principal` to disable all its enrolled keys. |
| Ordering with one partner is temporarily paused | Administrator | Publish a [lower trust revision](#agent-trust) for that pair and issue new grants for the activities that remain appropriate. |

**Application response.** Stop queued work locally as well. The database orders revocations and decisions by commit. An earlier permission may still be valid for up to five seconds, and a merchant may already have received the order. Use the merchant’s cancellation process for an operation in progress. A revoked ID stays retired.

**Another application.** When a support contractor leaves, an administrator can revoke that principal. The service checks issuer status when an existing grant is used, so delegations issued by a revoked user can no longer authorize work. Unrelated users retain their own grants.

[Revocation implementation](awsp/protocols/revocation.py) · [Owner and issuer tests](tests/test_protocols.py) · [Back to protocol index](#the-ten-protocols)

## A purchase from start to finish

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

## Application recipes

These designs use the same ten protocols in different combinations. The example routes above are available in the local fixture. For a real integration an operator must register the actual destination and verify what the endpoint does. The examples below describe application designs, not live provider integrations.

### Public inventory or fare monitor

A user wants periodic updates without giving the worker permission to change anything.

1. Register a fixed, bodyless GET route for a public feed. Set the required trust level to 1. Choose a purpose such as `inventory_check` and issue a grant containing only that route, no fields and zero monetary limits.
2. Give each scheduled check a new operation ID. Record `schedule` only for a trusted scheduler. Preserve `web`, `tool` or `mixed` when untrusted content supplies the next action.
3. Apply the destination’s combined traffic limit across workers. On `rate_limited`, delay the next poll. Cache results in the application when permitted by the destination.
4. Keep comparisons and alerts inside the application. Sending a user’s email to a provider is a separate submission that needs its own permission and confirmation.

**Boundary to check.** AWSP/1 uses exact paths without query strings. For dynamic product or flight searches, expose a reviewed feed with a fixed path or design a separately reviewed application adapter. Arbitrary search URLs are outside the current route model.

### Customer support and notification signup

A support team wants an assistant to help users subscribe to service updates. A customer record may contain a full profile even though the signup requires only an email address.

1. Register a `submit` route that accepts `email` for the notification purpose. Keep its grant budget at zero and assign the route a minimum trust level of 2.
2. In the trusted user interface, show the address and exact destination. Let the owner confirm the final bytes. If a help article or tool suggests a subscription, keep the suggestion separate from the user’s decision.
3. Dispatch the approved body once. Store the signed decision and the provider’s subscription reference separately so an operator can answer both “was it approved?” and “did it succeed?”
4. If the customer later revokes the grant, stop future submissions. Unsubscribing from an existing mailing list requires the provider’s own unsubscribe workflow.

### Procurement with multiple workers

A team shares a supplier order allowance across workers operating as the same enrolled agent. The operator approves the supplier and the user sets a cumulative budget.

1. Register the checkout route at level 3. Verify the supplier’s final-price and idempotency behavior. Require SKU and quantity and permit an address only where fulfillment requires one.
2. Reuse the same grant for orders that must share a budget. Allocate a stable merchant order ID per logical purchase. Have the owner review each final total in minor units, including taxes and delivery charges.
3. Before dispatch, enforce any required external payment evidence through the [payment integration](integrations/README.md#payment-projection). The provider must validate the original mandate. AWSP checks the verified projection when the application calls that helper.
4. On an uncertain result, pause the logical order. Compare the admission record, merchant order status and payment receipt. Avoid issuing a fresh order ID to force the same purchase through again.

### MCP and agent-to-agent workflows

An orchestrator receives a tool call or a typed message from another agent. Map the external name to a local route using the [integration adapters](awsp/integrations.py). Authenticate the upstream caller separately. Keep credentials in the host and preserve the source as the task moves between agents.

```mermaid
flowchart TD
    I[MCP call or A2A message] --> V[Host authenticates the caller]
    V --> R[Resolve an approved local route]
    R --> S[Keep tool or mixed provenance]
    S --> B{Requested action}
    B -->|Public read| C[Evaluate grant, fields and traffic]
    B -->|Submit or purchase| X[Deny the tool-initiated write]
    C -->|Verified allow| F[Fetch the approved resource]
    C -->|Denied| T[Return the reason to the host]
```

A tool can return catalog information. It cannot sign consent on a user’s behalf. The [integration guide](integrations/README.md) specifies which MCP and A2A message shapes are supported and which OAuth, Web Bot Auth and AP2 checks remain the responsibility of the application.

## Handling a decision in your application

A denial can happen before dispatch, at the HTTP boundary, inside the policy engine or after the system has already reserved an order. The correct recovery depends on which stage produced the result.

| What the application sees | What it means | Next action |
| --- | --- | --- |
| Local payload or route mismatch | The delivery no longer matches the signed proposal. | Reconstruct the request from trusted data and obtain fresh confirmation for a changed write. |
| HTTP 401 | The service rejected the outer proof. | Check enrollment, audience, time, revocation and whether the envelope was already used. |
| `outside_grant` or `purpose_denied` | The owner did not delegate this route or purpose under the active grant. | Stay within the original task or request explicit consent for a new scope. |
| `approval_required` or `approval_mismatch` | A write lacks a matching user confirmation. | Show the exact current request on a trusted device. |
| `field_denied`, `untrusted_write` or `unsafe_context` | The proposed data or source violates a rule. | Remove unnecessary data or stop the untrusted workflow. Preserve the actual source. |
| `trust_changed`, `policy_changed` or `revoked_grant` | Earlier permissions no longer apply. | Stop the work and check the current authority before starting a new task. |
| `order_used`, `operation_used` or `replay` | A previous identifier or signed proof was consumed. | Look up the earlier decision and downstream outcome before retrying. |
| `per_order_limit` or `budget_exceeded` | An order exceeds the authorized cap or remaining allowance. | Show the limit to the owner. Never split an order to avoid the cap. |
| Timeout, HTTP 503 or unverifiable receipt | The gateway has no usable permission. The service may have committed. | Do not dispatch. Reconcile state using the original identifiers and receipts. |
| Merchant timeout after a verified `allow` | The reservation committed. The external result is uncertain. | Check the merchant’s order record before making another attempt. |

## API and clients

Send `application/json` to `POST /v1/commands`. The [command schema](specifications/command.schema.json) defines the five top-level bodies. `propose` and `approve` are nested, independently signed messages. A successful HTTP exchange may still carry a denial. Verify the [result](specifications/result.schema.json) and check its outcome.

| Command | Signer | Accepted effect |
| --- | --- | --- |
| `trust` | Administrator | Publish the next origin-specific trust revision |
| `grant` | User who owns the agent | Create an immutable grant with a fresh ID |
| `execute` | Gateway | Check the proposed operation and consume the applicable limits |
| `revoke` | Administrator or authorized owner | Record a permanent denial for the target |
| `inspect` | Auditor | Return up to 100 earlier signed event records |

Use the [Python SDK](awsp/sdk.py) at the enforcement boundary. This integration excerpt assumes enrollment, grant issuance and independent user review are complete. It requires the host’s live objects and is separate from the local lab. `route` comes from local configuration. The trusted host supplies `observed_source` and `excerpts`.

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

The code, tests and documentation were developed with AI assistance. See [SECURITY.md](SECURITY.md) for assumptions and responsible reporting.
