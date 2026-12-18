# Agent Identity Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/identity.py) · [State model](../../architecture/system-design.md)

## What a receiver can establish

A signature proves possession of a key enrolled for a named principal in this deployment. The registry supplies its role and, for an agent, the ID of the user who owns it. An HTTP User-Agent string or a name inside the command cannot select a role. The enrollment operator is responsible for verifying the real identity behind each public key.

```mermaid
flowchart LR
  M[Signed frame] --> A[Match audience and key ID]
  K[Policy registry] --> A
  A --> W[Check issuance and expiry]
  W --> V[Verify Ed25519 signature]
  V --> R[Check principal and key revocations]
  R --> N[Insert unique nonce]
  N --> P[Authenticated principal]
```

## Enrollment and proofs

An operator enrolls `id, role, owner, keys` in the [policy](../../awsp/config.py). Each key contains a 32-byte public value in lowercase hex and `valid_from, valid_until` timestamps. One principal may have up to eight keys. The service rejects duplicate public keys, missing user owners and reuse of a service signing key as a client credential.

The receiver computes the key fingerprint independently. For the outer message it checks `aud`, then verifies that the key validity interval contains the entire envelope lifetime. Future timestamps fail. At most 120 seconds may separate `iat` and `exp`. The recipient verifies the signed encoding with the fixed envelope prefix before acquiring the state lock.

Inside the transaction the clock is sampled again. Both the principal and key must still be active. The receiver attempts to insert `(kid, nonce, exp)`. A conflict rejects an already accepted proof. The identity check runs independently on the gateway frame, the agent proposal and any user approval. A proposal must come from an agent and an approval from the owning user.

## Replay and failure behavior

Unknown credentials, wrong audiences, invalid outer signatures, revoked outer keys, and repeated outer nonces receive the same HTTP 401. A valid gateway may receive `invalid_proposal`, `invalid_approval` or `replay` when an inner proof fails. A signed denial consumes the outer nonce. The inner proofs roll back with a denied operation. Expired nonces can be reclaimed because the old proof has already expired and the service rejects clock regression.

A new key does not change the principal's quota or ownership. A registry change requires a policy revision and fresh attestations and grants. See [operational key handling](../../architecture/operations.md).

Run `python -m unittest tests.test_protocols.IdentityAndTrust -v` to exercise restart replay, time bounds, signature changes and cross-role behavior.
