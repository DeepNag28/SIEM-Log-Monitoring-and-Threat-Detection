# Pilot operations

## Initial identities in containers

For Docker Compose create a private .env with optional output settings (an empty file is enough for a local pilot). Initialize the named volume before first boot.

```sh
docker compose build
docker compose run --rm api python operations.py issue first.operator admin
docker compose run --rm api python operations.py issue first.sensor collector
docker compose up -d
```

Record each printed token in an approved vault. After launch, run operations through docker compose exec api. Use distinct operator names. Revoke unused tokens and issue replacement names before expiration.

For an empty Kubernetes volume set INITIAL_IDENTITIES on the northstar Secret. Supply one line of JSON, an array of objects with name, role and hash fields. Generate one random token per principal offline and give its hash to the bootstrap job. Example generator for an initial administrator, to be run in a private terminal.

```sh
python -c "import secrets,json,hashlib; t=secrets.token_urlsafe(32); print(t); print(json.dumps([dict(name='first.operator',role='admin',hash=hashlib.sha256(t.encode()).hexdigest())]))"
```

Use only the second line as INITIAL_IDENTITIES. Store the first line separately. Remove the bootstrap setting after the initial rollout. Bootstrap runs once against an empty identities table and sets 30-day expiration. Revoked accounts stay revoked. Keep deployment access separate from console access. Check that the EKS volume mounts as writable for UID 10001. The manifest assumes an existing private cluster. Use network policy, TLS, authenticated ingress and named access controls before making any connection outside the host.

## Change management

Stop new collection and drain deliveries before upgrades. Take a consistent backup first. Startup migrates prototype tables and links historical case evidence. Previous shared tokens are retired. Use the CLI to issue new principals. The old /close route is replaced by revision-checked POST /cases/{id}. Update collectors to use application/json. Do not run old and new processes against the same volume.

## Backup and retention

1. Run `python operations.py backup snapshot.db` from the application directory with DB pointing to the active database. Existing destinations are rejected. The utility uses SQLite online backup and integrity_check. Encrypt and restrict the copy, which contains evidence, token hashes and queued payloads.
2. Rehearse recovery in a separate directory with outbound networking disabled. Restore to a new filename without old WAL or SHM sidecars. Point DB to the copy. Verify the incident count, hash checks, oldest record and access controls. Rotate restored identities and check pending work for duplicate side effects before enabling delivery. Record actual recovery time.
3. Preview `python operations.py expire 90`. Only unlinked events older than 90 days are eligible. Add --apply only after approving the retention policy and legal holds. Replayed expired event IDs can be accepted again. Case-linked events, audit history, delivery payloads and backups have separate lifetimes. There is no automatic purge for these records.
4. If the DB becomes unavailable, stop writers, retain the DB and matching WAL files together and recover a validated snapshot. Reconcile missing offsets upstream. Avoid resetting Kafka consumer offsets without a replay plan.

## Monitoring and validation

- /health checks process liveness. /ready checks a database read. Neither establishes that every connector is healthy. Alert on sustained pending growth, nonzero northstar_dead, missing source heartbeats, disk pressure, unexpected authentication denials and ingestion delay.
- A 429 indicates the process request budget was reached. Back off and retry with unchanged event IDs. Put per-client quotas at the gateway. The local budget is shared across users. SQLite serializes writers. Operate a single application process and one replica.
- Keep collector checkpoints in a private dedicated directory on persistent storage. Use separate files per watched source. Newline termination is required. With rotation, finish the old file before switching. Copy-truncate rotation can lose events. Use Fluent Bit/Kafka for managed collection. A rejected record stops the direct collector for operator review. Kafka rejects are audited by partition and offset.
- Events and labels supplied by a collector are trusted. Source labels alone cannot prove separate machines. Verify provenance before acting. No autonomous enforcement is enabled. For external model access review privacy, cost and retention requirements. Local guidance is rule-based and cannot answer arbitrary questions.
- Run `python -m unittest -v`, `node --check ui.js`, `python benchmark.py` and `python browser_test.py` on a staging runner with Chrome. Set CHROME to a browser executable if needed. The browser harness uses synthetic data, an isolated temporary profile and a test-only framing exception.

## Release gates

Before accepting real organizational data, establish the tenant boundary, permitted data fields, required retention and peak event volume. Test and record each gate with the responsible system owner.

| Gate | Evidence required |
|---|---|
| Collection and availability | Sustained peak-rate test including broker outage, backpressure, restart, reconnect and replay |
| Access and isolation | Approved SSO/MFA, tenant separation, identity lifecycle checks and independent security review |
| Detection quality | Labeled historical replay, per-rule precision, missed incidents and approved thresholds |
| Evidence | Separate immutable archive, restricted encryption keys, access logs, restore drill and legal hold checks |
| External integrations | Staging receipts from HEC, SOAR, OpenSearch, notifications, enrichment and monitored delivery retries |
| Response | Human approval policy, verified scope and rollback exercise in a test environment |
| Operations | Observed SLOs, on-call ownership, vendor outage procedures, disk alerts, signed release and recovery targets |
| AI | Approved model, private-data review, redaction evaluation, cost limits and analyst verification |

No compliance certification, uptime guarantee or cross-industry approval is implied.
