# AWSP/1 wire specification

This document defines the repository's proposed profile. Capitalized MUST and SHOULD indicate requirements for implementations claiming compatibility with this profile. The five top-level commands share one endpoint. The ten protocol documents describe the checks applied during execution.

## Transport and encoding

Send one UTF-8 JSON object per HTTPS `POST /v1/commands`. Use `Content-Type: application/json` and identity content encoding. The service accepts up to 32,768 bytes. It rejects duplicate keys, floating-point values, non-finite values, extra properties, missing required properties, and duplicate strings in set-like arrays. Nullable fields must appear explicitly. The response body uses compact canonical JSON. A receiver MUST reject oversized results above 262,144 bytes.

Use [command.schema.json](command.schema.json), [result.schema.json](result.schema.json) and [policy.schema.json](policy.schema.json) for shape validation. The implementation adds cross-field checks, key windows, authorization and state constraints beyond JSON Schema. Run `python -m tools.export_spec` after editing a type, and review schema and vector diffs together.

### Envelope

| Field | Type and meaning |
| --- | --- |
| `v` | Exactly `AWSP/1`. An unknown version has no fallback. |
| `aud` | Deployment identifier. Match the local policy exactly. Use a distinct audience for each isolated deployment. |
| `kid` | Lowercase hex SHA-256 of the 32 raw Ed25519 public-key bytes. |
| `iat`, `exp` | Integer Unix seconds. Accept `iat <= now < exp`. A request MUST fit the key window and span at most 120 seconds. |
| `nonce` | Fresh 16 random bytes encoded as 32 lowercase hex characters. Unique per key during the message lifetime. |
| `body` | A single typed object with a required `kind`. |
| `sig` | 64 Ed25519 signature bytes encoded as 128 lowercase hex characters. |

AWSP control strings use printable ASCII. Identifiers match `[A-Za-z0-9][A-Za-z0-9_-]{0,63}`. Request IDs, grants and orders use 32 lowercase hex digits. Monetary values are integer minor units, bounded at 9,000,000,000,000. Currency is an uppercase three-letter code pinned by the operator. The structured merchant body can contain UTF-8 outside the control envelope.

### Canonical representation

Let `C(x)` be recursively sorted, compact JSON. Sort object keys lexicographically by ASCII bytes. Preserve array order. Use JSON literals and base-10 integers with absolute value below 2^53. Escape quote and backslash in strings. Emit printable ASCII directly, with no optional whitespace, HTML escaping or trailing newline. Hash the resulting bytes. This deliberately constrained profile can be implemented without a general-purpose JSON canonicalization library.

```text
kid          = hex(SHA256(raw_public_key))
unsigned     = envelope with only the outer sig field removed
signature    = hex(Ed25519.Sign(sk, b"AWSP/1\x00envelope\x00" || C(unsigned)))
command_hash = hex(SHA256(C(complete_signed_command)))
binding      = hex(SHA256(b"AWSP/1\x00approval\x00" ||
                          C({"proposal": signed_proposal, "evidence": evidence})))
event_digest = hex(SHA256(C(event)))
audit_sig    = hex(Ed25519.Sign(service_sk,
                               b"AWSP/1\x00audit\x00" || unhex(event_digest)))
```

`||` means byte concatenation. `\x00` is a single zero byte. The signed proposal and approval retain their inner signatures when the gateway signs the outer envelope. For an example, [conformance.json](conformance.json) contains a complete signed trust command, policy digest, service public key and expected signed result. Verify it at the fixture's `now`. The [example policy](policy.example.json) has public test identities with known key material. Never enable them in an operational registry.

## Message grammar

Every row lists the required fields in addition to `kind`. The [Pydantic models](../awsp/models.py) define the closed vocabulary.

| Body | Required fields | Rules |
| --- | --- | --- |
| `trust` | `agent, origin, revision, level, rpm, until` | Admin only. Next consecutive revision. Integer levels 0–3. Lifetime up to 30 days within the issuer key window. |
| `grant` | `grant_id, agent, origin, revision, routes, fields, purpose, currency, per_order, budget, until` | Owner only. `revision` is the current trust revision. Lifetime up to 24 hours and bounded by trust and the issuer key window. |
| `propose` | `operation_id, grant_id, route, origin, path, action, purpose, payload_hash, payment` | Agent signature. Nested inside `execute`. Payment is null except for purchases. |
| `approve` | `binding` | Owner signature over the binding above. At most 60 seconds. Required on each write. |
| `execute` | `proposal, evidence, approval` | Gateway signature. Evidence has `source, signals, fields`. Bodyless reads require a null approval. |
| `revoke` | `target, identifier` | Target is `key`, `principal` or `grant`. Users may revoke their own grants. |
| `inspect` | `after, limit` | Auditor only. Exclusive sequence cursor and 1–100 earlier records. |
| `result` | `record, records` | Signed service reply. `record` describes this decision. `records` holds any requested history. |

A `payment` object contains exactly `order_id`, `amount` and `currency`. For a purchase, both the route and the consent grant must permit `sku` and `quantity`. The gateway computes `fields` from actual keys in `data`. It sends a SHA-256 digest of the exact merchant request bytes in `payload_hash`. A read has the SHA-256 of zero bytes. The [gateway SDK](../awsp/sdk.py) defines the serialization of `{"data": ..., "payment": ...}` for writes.

### Sample grant body

This unsigned body is illustrative. Wrap it with the owner key, choose a fresh grant ID and set a live expiry for your environment.

```json
{
  "kind": "grant",
  "grant_id": "274b34f9287c4471acc64bcec388ca20",
  "agent": "assistant",
  "origin": "https://merchant.example",
  "revision": 1,
  "routes": ["catalog", "checkout"],
  "fields": ["sku", "quantity"],
  "purpose": "shopping",
  "currency": "INR",
  "per_order": 250000,
  "budget": 500000,
  "until": 1900001800
}
```

## Results and retries

A nested event contains `seq, timestamp, actor_hash, command_hash, policy_hash, kind, outcome, code, previous`. The outer record adds `digest` and `sig`. The service signs the complete result with a dedicated pinned key. The client MUST verify both signatures, service identity, audience, command hash, policy hash, expected action kind and time window. The three outcomes have different meanings.

- `accepted` acknowledges a control-plane command. It never permits delivery.
- `allow` permits the initiating gateway to dispatch that exact execution once within at most five seconds. The client MUST discard stale responses and keep the verified decision coupled to the in-flight operation.
- `deny` carries a reason code. Remediate the cause before making a new request.

| HTTP status | Meaning and client behavior |
| --- | --- |
| 200 | Verify the signed result, including denials. Never act on status alone. |
| 400, 413, 415 | Correct a malformed, oversized or unsupported request. |
| 401 | Invalid outer identity, lifetime, revocation or replay. No usable permission. |
| 429 | An ingress limit may reject traffic before it reaches the application. |
| 503, network failure, invalid receipt | Stop delivery. Reconcile the command and merchant state before any retry. |

A new outer nonce is necessary after a signed denial. The decision savepoint rolls back internal nonce writes on denial. An accepted proposal consumes its nested nonce, operation ID, and any order ID. Grant and order uniqueness persist beyond envelope expiry. The [system design](../architecture/system-design.md) covers uncertain outcomes.

## Versioning and references

Breaking changes require a new wire version and test vectors. Reject unknown kinds and fields in AWSP/1. Keep the deployment policy revision distinct from the protocol version and each trust revision.

The signature primitive is described in [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032). For general JSON canonicalization see [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785). AWSP limits the input alphabet and numbers to the narrower rules above. [OWASP transaction authorization guidance](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) informs the detached approval step.
