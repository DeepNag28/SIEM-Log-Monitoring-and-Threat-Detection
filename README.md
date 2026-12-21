# Northstar | Live monitoring

Northstar is a Python security and operations console for a single organization. It collects events, correlates activity across sources, and gives analysts a shared incident queue with evidence and an audit trail.

**[SOC workflow](SOC-WORKFLOW.md)** · **[Operations and recovery](RUNBOOK.md)** · **[CI and deployment](.github/workflows/verify.yml)**

## How an event becomes an incident

```mermaid
flowchart TD
    Sensor["Suricata EVE and disk readings"] --> Engine["Normalize and evaluate events"]
    Feeds["API and Kafka collectors"] --> Engine
    Engine --> Store["SQLite event history"]
    Engine --> Rules["Detection rules and traffic baseline"]
    Rules --> Queue["Incident queue"]
    Queue --> Evidence["Inspect linked evidence"]
    Evidence --> Decision{"Analyst verdict"}
    Decision -->|Confirmed| Response["Escalate and verify remediation"]
    Decision -->|Benign or false positive| Record["Document the decision"]
    Response --> Record
    Record --> Report["Resolve and export report"]
    Record -->|New evidence| Evidence
```

Local mode measures disk usage. Network visibility requires a connected sensor. External services and conditional AWS deployment require separate configuration. Review the release gates in the runbook before accepting sensitive data.

## Start on Windows

1. Extract the entire archive to a private, writable folder. Python 3.12 or later and Flask are required. If necessary, run `python -m pip install -r requirements.txt` inside the folder.
2. Double-click **Start-Northstar.cmd**. To monitor Suricata too, drag an existing eve.json onto that launcher instead. Only use files you are authorized to process. The collector reads existing records on first launch and then follows new lines. Historic records are evaluated at receipt time.
3. Save the administrator token printed in the console on first launch. Enter it at http://127.0.0.1:8787. The token expires after 30 days. It is not redisplayed after restart.
4. Keep the terminal open. Stop with Ctrl+C. Run the same launcher from the same folder to keep your database. Use the same file argument to resume Suricata collection at the saved checkpoint.

Local mode starts with an empty event store. It records actual disk usage every minute. The dashboard updates every 30 seconds. A reading of 90% or more opens a storage incident. Events shows individual readings. Without another source you will only see storage monitoring. File collection failures appear in the console and audit log.

The local launcher binds only to loopback. Use the separate server instructions below for a managed installation. Never expose the local launcher over a network. If you lose a token, stop the server, issue a replacement with a new name and revoke the old identity from the same directory. Keep northstar.db, checkpoint files and backups private.

## Server installation

Use separate terminals with the same working directory and DB setting. Default storage is northstar.db. Save each printed token privately. Install requirements.txt first. Stop the local launcher before running the managed service. Use one process per database.

```powershell
python operations.py issue deep.operator admin
python operations.py issue gateway01 collector
python app.py --serve
```

Sign in with the admin token. In a second terminal use the collector token when prompted. The following PowerShell 7 commands start a live Suricata EVE feed.

```powershell
$env:COLLECTOR_TOKEN = Read-Host -MaskInput "Collector token"
python collector.py F:\Suricata\log\eve.json --format suricata --host sensor01 --state sensor.cursor --follow
```

Substitute the actual EVE path. The direct collector reads from the beginning on first use. It also accepts sshd text logs, nginx JSON and CloudTrail JSONL with one event per line. Each native record is normalized to selected fields. Preserve original logs separately. Suricata alerts create IDS cases. Only label a flow outbound after verifying direction upstream. The native API envelope for this is {"format":"suricata","id":"s1","host":"sensor","outbound":true,"record":{"event_type":"flow","flow":{"bytes_toserver":120000000}}}.

Issue viewer, analyst and metrics principals using the same command. Use --days to choose a lifetime from 1 to 365 days. Revoke instantly with `python operations.py revoke gateway01`. Names cannot be reused. See RUNBOOK.md for container initialization, backups and release criteria.

## API

Send Authorization Bearer credentials and Content-Type application/json for JSON bodies. Public routes serve static assets, /health and /ready. Each screen refreshes every 30 seconds outside the investigation dialog.

| Role | Routes |
|---|---|
| viewer | GET /overview?state=open&q=worker&offset=0 |
| analyst | Viewer plus GET /search?q=host, /report/1?offset=0, /audit and POST /cases/1, /ask/1 |
| admin | Analyst plus GET /deliveries and POST /retry/1 |
| collector | POST /events or /batch with {"events":[...]} for up to 100 events per 64 KiB request. Inspect per-item results for errors. |
| metrics | GET /metrics for Prometheus |

Case edits use the current revision. To claim, send {"revision":0,"action":"claim"}. To resolve after that, send {"revision":1,"action":"resolve","verdict":"confirmed","note":"Verified with the asset owner"}. Actions note and reopen require a note. A conflict returns HTTP 409. Reload before editing again.

## Assistant

POST /ask/1 with {"question":"Why did this trigger?"} uses local playbooks. It can summarize signal thresholds, evidence sources, owners and next checks. It cannot edit cases or run commands.

Optional external guidance requires ALLOW_AI=yes, OPENAI_API_KEY and OPENAI_MODEL in the server environment plus external set to true for each request. The checkbox resets after use. The server sends the question, detection label, severity, evidence count and resolution flag to the OpenAI Responses API with store disabled. Never include sensitive information in questions. The application excludes raw evidence, notes, hostnames, IPs and user identity from automatically supplied context. Provider usage charges may apply. Confirm all suggestions with the evidence.

## Event contract and interpretation

Required strings id (globally unique), host, source and kind, each 1–128 characters. Optional ip is the common client address. Optional value is a nonnegative integer defaulting to 1. Preserve additional sanitized evidence fields. Replays with the same ID and canonical body are idempotent. A conflicting ID returns 400. Limit payloads to 64 KB. Strip secrets upstream. Windows use receipt time, so historical replay can distort results.

| Source example | Upstream normalization | Detection |
| --- | --- | --- |
| Server authentication | failure, count | 5 failures per IP in 5 min |
| Container file monitor | encrypt, files showing encryption indicators | 50 files per host in 5 min |
| Cloud audit | grant_admin, successful privileged assignment | Any grant |
| API gateway | api_denied, count | 10 denials per IP in 5 min |
| Firewall | traffic, outbound bytes per fixed interval | 100 MB per sample or unusual volume |

Missing IP falls back to host for counters. Other kinds are retained. Two distinct signal kinds across two source labels sharing an IP in 10 min, including encryption or a grant, open a critical case. NAT and legitimate administration can generate false positives. Duplicate detections cool down for 5 min. ATT&CK tags are hypotheses. Unknown techniques remain blank.

Per-host five-nearest-neighbour novelty detection uses 20–120 previous traffic samples, a median and median absolute deviation threshold and a 10 KB floor. Repeated high-volume modes suppress novelty alerts. Hard thresholds always win. Synthetic tests do not establish field accuracy. Validate with labeled traffic before tuning. SLA counts open cases older than one hour. Reports include subsequent matching signals during cooldown. SHA-256 detects changed bodies but a database administrator can rewrite both copies.

## Integration checklist

The Python consumer evaluates normalized events before forwarding to Splunk. Each enabled output gets its own durable SQLite queue entry. One worker retries failed deliveries with capped backoff. Eight failures move an item to the admin delivery queue. Requeue after correcting the issue. SOAR replays request review only. At-least-once delivery may duplicate external alerts. Review pending count and audit entries. Disabled outputs receive no backfill.

- Point Fluent Bit at normalized JSON lines under /logs with deploy/fluent-bit.conf and writable /var/lib/fluent-bit. Map native syslog, container, application and cloud records upstream. The sample is not a parser for arbitrary vendor formats. Set KAFKA to comma-separated TLS brokers on both collector and service. Create topic northstar. For native Python install kafka-python==2.2.15. Use trusted CA certificates. Configure broker access separately. Invalid records are audited by offset and skipped.
- Set HEC to the full HTTPS Splunk /services/collector/event URL and HEC_TOKEN to a token defaulting to index northstar. Use deploy/splunk.spl as a scheduled correlation search. Avoid duplicate notifications if both engines alert.
- Set SEARCH to an HTTPS OpenSearch index URL and SEARCH_BASIC to base64 of username:password with narrowly scoped write access. Set SLACK to an HTTPS incoming webhook. ABUSE_KEY enables AbuseIPDB checks of public alert IPs. Scores appear in /audit. Review data sharing before enabling.
- Set SOAR to the HTTPS Splunk SOAR /rest/container URL and SOAR_TOKEN to its automation token. Create the northstar label. Containers default to review. To test automated requests only in an isolated environment, AUTO_BLOCK=yes and APPROVED_IPS must explicitly list individual eligible public IPs separated by commas. Only a fresh cross-source alert can request a temporary block. A separately configured SOAR playbook must validate the request, protected ranges, current incident status, expiry and rollback before any enforcement. No firewall changes or host isolation are performed by this code.
- Use deploy/prometheus.yml with a mounted metrics token and reachable node-exporter. Import deploy/grafana.json with Prometheus as default datasource. Adjust DNS for your network.

## Deployment

Push the **contents** of this directory to a GitHub repository. The workflow tests and builds on pushes and pull requests. Deployment is disabled until configured. Provision an existing AWS EKS cluster, default block storage class, ECR repository northstar, GitHub OIDC role scoped to the production environment, EKS access and kubectl connectivity. In the selected default namespace create a northstar Secret with the environment keys, for example `kubectl create secret generic northstar --from-env-file=.env`. Configure GitHub variables AWS_ROLE, AWS_REGION, EKS_CLUSTER and repository variable ENABLE_EKS=yes. Protect main and production. A main push runs Ansible against EKS. For manual rollout use `ansible-playbook deploy/site.yml -e image=YOUR_ECR_IMAGE` with the intended kubectl context. Access via `kubectl port-forward service/northstar 8787:8787`. Reapply a previous image for rollback.

## Deployment limits

Use one replica with local block storage. No HA, tenant isolation, managed archival or automatic retention. Plan capacity for unbounded event, audit and retry storage. Before live use add managed identity, immutable evidence storage, encrypted backups, scheduled retention, monitored worker health, load testing and verified vendor contracts. Docker, AWS, Kafka, Splunk, OpenSearch, Grafana and external webhooks require environment-specific validation.
