# Agent Data Privacy Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/privacy.py) · [State model](../../architecture/system-design.md)

## Data flow

The trusted gateway retains delivery values, serializes the approved payload and computes its SHA-256 digest. The service receives a typed proposal and evidence containing field names, source and signals. It does not need the raw address, email, page content or payment instrument.

```mermaid
flowchart LR
  F[Structured input] --> G[Validate local field types]
  G --> B[Freeze UTF-8 delivery bytes]
  B --> H[Compute digest and field names]
  H --> S[Check policy and consent]
  S -->|Signed allow| G2[Verify and send original bytes]
  B --> G2
  S --> L[Event with command digest]
```

## Field contract

| Field | Gateway constraint |
| --- | --- |
| `email` | Nonempty string, basic address shape, at most 256 characters. No proof of deliverability. |
| `display_name`, `shipping_address` | Nonempty text up to 256 characters. Exclude Unicode control and format categories. |
| `sku` | 1–64 ASCII letters, digits, underscores or hyphens. |
| `quantity` | Integer from 1 through 1,000. |
| `password`, `card_number`, `payment_token`, `access_token` | Always denied in this profile, including when present in an attempted route configuration. |

Unknown fields are rejected. On every call the actual fields must be a subset of both the registered route and the user's grant. The grant itself can name only fields allowed by at least one selected route. A checkout must include `sku` and `quantity`. A bodyless read carries no fields and the SHA-256 of empty bytes.

## Enforcement and retention

The [SDK](../../awsp/sdk.py) copies the flat input, checks its shape, builds a compact JSON body with separate data and payment objects, and compares the digest to the signed proposal. An altered address stops delivery even if the route would otherwise allow that field. The user confirmation also includes the observed field labels. Do not let the agent provide a replacement delivery object after approval.

Field names do not prove semantic correctness. Use trusted application records for identity and address fields. Add domain-specific data-loss controls for free text, limit access to logs and avoid retaining raw request bodies. Identifiers, hashes, timing and order totals can still be sensitive. Use encrypted storage and an explicit retention schedule.

Failures include `restricted_data`, `field_denied`, `read_body` and `missing_cart_fields`. [Boundary tests](../../tests/test_boundary.py) demonstrate byte changes, invalid data and separation of raw data from approvals. [Protocol tests](../../tests/test_protocols.py) cover field intersections and prohibited labels.
