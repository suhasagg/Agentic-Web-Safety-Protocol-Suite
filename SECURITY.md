# Security model

AWSP/1 is a proposed protocol suite. Its security properties depend on deployment controls and trustworthy signers. Use independent review and a controlled staging deployment before enabling real external effects.

## Trusted computing base

| Component | Assumption | Consequence if violated |
| --- | --- | --- |
| Enrollment and policy distribution | Public keys, owner bindings and route definitions are independently reviewed. | A false enrollment or mislabeled route can authorize an unintended destination. |
| Owner device | Only the owner controls the key and sees the exact material details. | A valid signature may represent a decision the user never made. |
| Gateway | Source, fields, payload and egress are derived by trusted code. The agent cannot bypass it. | The service cannot inspect a payload it only sees by hash or prevent a separate network path. |
| Service, database and clock | One active writer history, intact state, controlled signer and synchronized time. | A rollback or a compromised signer can defeat the decision history. |
| Merchant | Honors ids, order totals and idempotency. | One authorized operation can still have an unintended external outcome. |

## Controls and remaining risks

AWSP authenticates enrolled keys. It cannot establish a person's real-world identity without an enrollment process. A trust statement records an administrator's decision. Merchant reputation requires independent verification. Treat untrusted websites and model output as data. The scanner supplies extra warning signals. Source isolation, human approval and constrained routing remain necessary even when it reports no signals.

A grant budget applies to one grant. Obtain explicit consent when replacing or adding a grant. No global account-wide budget is inferred. The service records admissions and reserves the authorized amount. Payment authorization by a processor, settlement, reconciliation, cancellations and refunds belong to the destination integration.

Receipts bind to the request and expire quickly. The gateway verifies them only for the originating request. A committed admission cannot be recalled by deleting a grant. The revocation protocol stops subsequent decisions and cannot cancel external effects already in progress.

The audit ledger contains pseudonymous values and operational metadata. It is tamper-evident relative to a pinned key and separately retained checkpoint. Protect the underlying database, hold independent backups and prevent administrators from silently replacing both state and anchors.

## Deployment checklist

- Deny model processes access to owner keys, gateway credentials, unrestricted shell tools, ambient browser sessions and direct outbound connections.
- Use separate keys and operating accounts. Require TLS at ingress, authenticate clients and verify service and policy pins. Limit request volume before signature work.
- Enforce destination allowlists at the network boundary and exact action semantics at the API boundary. The generic transport cannot establish that a site's GET endpoint is actually safe.
- Reject missing upstream evidence where OAuth, Web Bot Auth or a payment mandate is required. The integration helpers expect verified input.
- Preserve external order IDs, signed receipts and encrypted checkpoints. Test failures and account for the short gap between admission and execution.
- Reject known fixture keys. Replace every example value before deployment. Keep private keys, local configurations, raw data and production logs out of source control.

## Reporting

Use the repository's private vulnerability reporting feature if available, or arrange a private contact with a maintainer. Include the affected version, expected behavior, observed behavior and a sanitized reproduction using only dummy data. Never post live credentials, private signing material, personal records or real payment details in an issue.

See the [operations guide](architecture/operations.md) and [system design](architecture/system-design.md) for rollback, restoration and incident handling.
