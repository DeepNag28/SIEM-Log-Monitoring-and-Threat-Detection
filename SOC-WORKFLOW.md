# Northstar SOC workflow

## Start a shift

1. Start Northstar with the authorized EVE file as described in the [setup guide](README.md). Keep the sensor running.
2. Open **Events**. Search for `system` and `suricata` separately and check their latest timestamps. A recent disk sample confirms only local storage monitoring.
3. Check **Audit** for collection failures. Administrators can review **Delivery** for failed outputs. Confirm the destination is healthy before requeuing items.
4. Open **Incidents** and filter to **Critical open**. Then check all open cases for overdue work. The dashboard uses a one-hour resolution target.

## Investigate a case

| Step | Action | What to record |
|---|---|---|
| Take ownership | Select **Inspect** and **Assign to me** | Case ID, owner and scope |
| Inspect | Expand the linked evidence and check its hash status | Host, IP, source, event IDs and time range |
| Corroborate | Search **Events** and compare original sensor or application logs | Supporting and conflicting observations |
| Ask for guidance | Ask “Why did this trigger?” or “Which sources are involved?” | Checks that still require human verification |
| Document | Add a note and save it | Findings, uncertainty, escalation reference and next action |

If an evidence hash fails, preserve the original logs and escalate the discrepancy. Northstar evaluates arrival time. Historical imports can group unrelated events into the same window. Confirm original times and shared IP attribution before taking action.

For a Suricata alert, locate the native EVE record on the sensor. Compare its timestamp and flow details with an authorized packet capture in Wireshark if available. Northstar stores selected normalized fields, so retain the native logs separately.

## Decide and close

- **Confirmed** means evidence supports the incident. Follow the organization's response process, confirm the outcome, and document who approved any containment.
- **Benign** means the observed activity occurred and was authorized. Record the change ticket or other confirmation.
- **False positive** means the detection misclassified the activity. Identify the incorrect assumption and suggest a rule adjustment.
- **Reopen** when new evidence changes a previous decision. Explain the change.

Save a note with the resolution. Export the JSON report from **Inspect** and repeat for every evidence page. A page holds up to 100 evidence items and includes the latest 200 timeline entries. Store exports in the approved evidence repository. Keep raw logs, tokens, reports and screenshots containing private information out of Git.

## Handoff

Review **Audit** and hand off outstanding case IDs, owners, overdue work, affected sources and pending checks. Use this template in the authorized case system.

```text
Case ID and owner
Affected assets and time zone
Evidence references and integrity checks
Assessment and remaining uncertainty
Approved response and verification
Next action, owner and deadline
```

## Engineering workflow

Pushes and pull requests run the [GitHub Actions workflow](.github/workflows/verify.yml). It installs Python dependencies, runs the unit and integration suite, checks JavaScript syntax, exercises the browser workflow and builds the container. A successful push to main can deploy to an existing EKS cluster only when ENABLE_EKS is set to yes and the AWS environment is configured. Keep deployment disabled until the [release gates](RUNBOOK.md) are met.
