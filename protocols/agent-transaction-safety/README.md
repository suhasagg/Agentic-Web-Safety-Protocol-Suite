# Agent Transaction Safety Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/transactions.py) · [State model](../../architecture/system-design.md)

## Safety objective

Bound the value the user authorizes across a grant and prevent multiple admissions for the same merchant order. The service reserves authorization capacity. A separate merchant or payment processor performs settlement.

```mermaid
flowchart TD
  C[Confirmed operation] --> P{Purchase route?}
  P -->|No| N[Require null payment]
  P -->|Yes| V[Validate currency and per-order caps]
  V --> U[Insert unique origin and order ID]
  U --> S{Enough grant budget?}
  S -->|Yes| W[Increment spent and sign event]
  S -->|No| X[Roll back order and traffic]
  W --> K[Commit before returning permission]
  K --> G[Gateway sends idempotent order]
```

## Payment and amount rules

The proposal includes `payment.order_id` as a 128-bit random identifier, `payment.amount` as a positive integer in minor units, and `payment.currency` as the policy currency. Reject zero, fractions, numeric strings and booleans. Checkout data must include SKU and quantity. The owner approval binds the body digest, payment, merchant, order, delivery fields and context.

1. Require a payment for purchases and null for reads or submissions.
2. Match the grant currency. Check the smaller of `grant.per_order` and `route.max_amount`.
3. Insert `(origin, order_id, grant_id, amount)` under an origin-wide uniqueness constraint. A second grant cannot pay the same order again in this database.
4. Execute a conditional update of the grant where `spent <= budget - amount`. Exactly one row must change. Otherwise roll back the order and traffic insertion.
5. Commit the signed decision and reservation together. Deliver with the order ID as the downstream idempotency key.

With a cap of 500,000 paise and 400,000 already reserved, only one of two concurrent 100,000-paise orders can succeed. [Atomicity tests](../../tests/test_storage.py) also race fifteen requests for five available reservations.

## Operational failure modes

`currency_mismatch`, `per_order_limit`, `order_used` and `budget_exceeded` stop delivery. If the service or merchant response is missing, look up the existing order before taking further action. Reservations are conservative and never released automatically after a timeout. A refund or cancellation is a separate business process. A new grant represents a new independently approved budget.

The [AP2 evidence check](../../awsp/integrations.py) compares an already verified mandate's merchant, cart digest, amount, expiry, currency and order ID. If your deployment requires this evidence, run the check at the trusted gateway before dispatch and refuse missing evidence. Confirm processor-specific unit scales and require the merchant to enforce the authorized final total including fees and taxes.
