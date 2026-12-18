# Deployment and recovery

## Choose a topology

Use one audience per isolated deployment. A single-host installation can use a durable SQLite file on local storage. A multi-worker deployment across hosts needs one writable PostgreSQL database for that audience. Keep the decision endpoint private and authenticate the transport. No application-level payment credentials are required on the decision host.

Before provisioning, verify the [local demo](../examples/demo.py) and [HTTP test](../tools/http_smoke.py). Both generate throwaway keys. Never copy the deterministic credentials from the conformance fixture into a live policy.

## Provision identities

Create the service signing seed on the decision host. Each client generates its own key in a separate environment under its own account. Never collect the agent, administrator, user and gateway private keys together in a production service. The first command below assumes a fresh deployment directory.

```bash
umask 077
mkdir -p local
python -m awsp.cli keygen local/service.seed
```

The CLI creates a fresh 32-byte seed with mode 0600 and prints only the public key and fingerprint. It will not overwrite a file. On each client device repeat `python -m awsp.cli keygen local/client.seed`. Distribute the service public key through an authenticated configuration channel and enroll the clients' public keys after verifying their owners.

Use [policy.example.json](../specifications/policy.example.json) as a **shape example only**. Create `local/policy.json` with a distinct audience, revision 1 and your own values for every principal and key. Service startup requires the user, agent, gateway, admin and auditor roles, at least one route, and a different signing key for the service. Use unique, stable principal IDs and explicit UTC key windows. Review route ownership, legal data fields, purpose, action, trust threshold and maximum order amount before deployment. A read route must be free of side effects.

```bash
python -m awsp.cli check-policy local/policy.json
export AWSP_POLICY="$PWD/local/policy.json"
export AWSP_SEED="$PWD/local/service.seed"
export AWSP_DATABASE="$PWD/local/state.db"
python -m uvicorn awsp.server:factory --factory --host 127.0.0.1 --port 8080 \
  --no-access-log --no-proxy-headers --limit-concurrency 64
```

Pin the returned policy digest in the gateway client. Review the SQLite file's ownership and set private directory permissions. Configure a service supervisor and authenticated ingress. The application only accepts commands on `POST /v1/commands`. Health probes are `GET /livez` and `GET /readyz`. Readiness performs a real state and head check and may wait on the writer lock.

### Container option

Build with `docker build -t awsp:local .` from the repository root. [Compose](../deploy/compose.yaml) mounts `local/service.seed` and `local/policy.json` read-only. Provision both files for container UID 10001 before starting. The private seed must remain readable only by that account. The named state volume must be writable by UID 10001. Run `docker compose -f deploy/compose.yaml up -d --build`. The host exposes only loopback port 8080.

The [NGINX example](../deploy/nginx.conf) assumes a host-level reverse proxy. Replace the hostname and certificate paths with your own. Provision mutually authenticated clients. Apply per-principal limits appropriate to your traffic behind the proxy and keep the ASGI port unreachable by untrusted networks. Restrict gateway egress to reviewed DNS destinations and IP ranges. The built-in merchant adapter validates TLS, does not follow redirects and makes one attempt.

### PostgreSQL option

Install `python -m pip install -r requirements-postgres.txt`. Set `AWSP_DATABASE` through a secret manager to a PostgreSQL connection URI using a dedicated database or schema, a restricted role and certificate verification. Use `sslmode=verify-full` with your trusted CA. The initial process creates its tables and indexes. Provision schema permissions accordingly. Restrict DDL to the deployment role in environments where startup migrations are managed separately and confirm startup behavior against those permissions before rollout.

Each worker opens a connection for each transaction. Configure ingress concurrency below the available connection budget, including headroom for audit and administration. The advisory lock is database-wide for AWSP writers. Use one primary, preserve committed transactions through failover, and prevent split brain. A stale replica must never serve decisions. The configured database identity binds audience, schema version and service signer.

## Issue and verify commands

The SDK client needs the locally held key, pinned service public key, reviewed policy digest, and verified HTTPS transport. The following client is constructed independently for each role. A trust publisher and user have different keys. No part of this configuration should come from an LLM or fetched page.

```python
import ssl
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from awsp.config import load_policy, load_seed
from awsp.sdk import Client, https_transport
from awsp.wire import digest

def client_for_role(policy_path, seed_path, service_public_hex, service_origin,
                    ca_file, client_cert, client_cert_key):
    policy = load_policy(policy_path)
    tls = ssl.create_default_context(cafile=ca_file)
    tls.load_cert_chain(client_cert, client_cert_key)
    return Client(policy.audience, load_seed(seed_path),
                  Ed25519PublicKey.from_public_bytes(bytes.fromhex(service_public_hex)),
                  https_transport(service_origin, context=tls), digest(policy))
```

Use `client.issue(Trust(...))` under an administrator identity and `client.issue(Grant(...))` under the owner. See [the example message constructors](../examples/environment.py) and [wire grammar](../specifications/README.md). The client's `issue` method verifies the response and raises `Denied` on a signed business denial. Errors and timeouts stop dispatch. Retain command hashes and signed receipts in an access-controlled application record for reconciliation.

## Review a write

The gateway prepares the exact body, source and ordered fields. On a separate trusted device, inspect the signed proposal and the data object. For the Python profile, `data.json` holds only the outgoing fields. The payment object is already in the signed proposal. Use a secure file exchange and a private terminal. The command prints the actual fields, which may be sensitive.

```bash
python -m awsp.cli approve --policy local/policy.json --user-key local/user.seed \
  --proposal local/proposal.json --data local/data.json --source human \
  --output local/approval.json
```

Type `APPROVE` only after reviewing the destination, identity, amount in minor units, item, purpose and all outgoing fields. The command expires the approval within 60 seconds or sooner if the proposal or user key expires. It requires an interactive terminal and never overwrites the output. The source must come from observed provenance. Externally derived writes remain blocked. Return the signed approval to the gateway. An independent trusted UI can call [review](../awsp/approval.py) directly.

## Monitor, verify and recover

- Monitor HTTP 401, 413, 429 and 503 rates at ingress. Configure the `awsp` Python logger at INFO for decision counts, outcomes, reason codes, sequence and elapsed time. Never log raw messages, credentials or approval screens. Watch lock latency, connection pressure, storage growth, clock offset and checkpoint age.
- Take transaction-consistent backups. Use SQLite's backup API for a live WAL database. For PostgreSQL, use a consistent snapshot and a tested recovery procedure. Encrypt and restrict all backups. Keep copies of the active policy, key identifiers and encrypted signing-key recovery material under separate access controls.
- Run full history verification on a consistent isolated snapshot. The verifier takes the database writer lock while reading. Save the checkpoint outside the database under separate control and compare on the next run. The following commands assume `AWSP_DATABASE` points at the copy and `SERVICE_PUBLIC_HEX` came from trusted provisioning.

```bash
python -m awsp.cli verify-audit --public "$SERVICE_PUBLIC_HEX" > local/checkpoint.json
python -m awsp.cli verify-audit --public "$SERVICE_PUBLIC_HEX" --anchor local/checkpoint.json
python -m awsp.cli simulate-limit --public "$SERVICE_PUBLIC_HEX" --rpm 25
```

Simulation checks the signed history and admission count, then replays accepted timestamps for a per-agent ceiling. It cannot prove that the materialized traffic rows were individually untampered, predict new demand or automatically change permissions. Require operator review before applying any policy change.

**Policy rollout.** Prepare a higher policy revision and distribute its digest. Drain old workers. Activate the revision and check readiness. Publish the next trust revision for each affected relationship and issue new grants. A code rollback must retain the current policy or use a higher reviewed revision. Reverting the database to bypass a revision check can revive spent orders and revoked credentials.

**Key incident.** Revoke affected client keys or principals from a separate administrator device. Pause delivery for uncertain operations. Provision replacements under a new policy revision. The service signer is pinned for the lifetime of a database. This version has no online signer rotation. Migrate it during a controlled outage with a final trusted checkpoint, a fresh audience and reconciled order history. Keep old public keys for verification and preserve revocations and merchant deduplication across the migration.

**Restore.** Stop dispatch and restore into isolation. Verify the latest retained anchor, signed chain, policy, signer and time watermark. Reconcile any orders and revocations newer than the restored state from separately retained evidence. Do not resume if you cannot establish the current authorization budget and idempotency history.

## Release checks

Run the complete SQLite suite first. The optional PostgreSQL test harness creates a unique schema per test and drops only that schema on cleanup. Use a dedicated test database with schema creation privileges. Never point the harness at a live system.

```bash
python -m pip install -r requirements-postgres.txt
python -m unittest discover -v
AWSP_TEST_POSTGRES="$TEST_DATABASE_URI" python -m unittest discover -v
python -m tools.export_spec --check
python -m tools.http_smoke
node --test sdks/typescript/index.test.ts
(cd sdks/go && go test -race ./...)
docker build -t awsp:check .
```

Exercise your TLS ingress and downstream sandbox, merchant idempotency, recovery from a lost acknowledgement, revoked key propagation, backup restore and peak concurrency. Review third-party dependencies and pin container digests in your release process. Run an independent security review before handling real payments or sensitive production data.
