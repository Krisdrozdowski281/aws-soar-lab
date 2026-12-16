# AWS SOAR Lab (n8n)

A lightweight SOAR (Security Orchestration, Automation and Response) pipeline. An AWS GuardDuty finding comes in, and the pipeline triages it, enriches it with threat intelligence, routes it to the right playbook, notifies Slack, opens a Jira ticket, isolates the affected EC2 instance when the rules allow it, takes forensic snapshots, and writes an audit record.

Built as a blue-team portfolio project. Orchestration runs in self-hosted n8n on a private machine; the AWS side is one CloudFormation template.

**Status:** Stage A (local build, dry-run AWS actions) is complete and tested. Stage B (live AWS) is ready to deploy and has not been run yet.

## Architecture

```mermaid
flowchart LR
  subgraph AWS
    GD[GuardDuty finding] --> EB[EventBridge rule<br/>source aws.guardduty]
    EB --> Q[(SQS queue<br/>+ dead-letter queue)]
    L[Lambda responder<br/>quarantine SG + EBS snapshots]
    DDB[(DynamoDB<br/>audit table)]
  end
  subgraph PC[Private PC: n8n in Docker, no inbound access]
    IN[SQS intake<br/>pulls every minute] --> V[Verify + unwrap]
    V --> T[Triage<br/>severity, type, resource, IP]
    T --> D[Dedupe]
    D --> E[Enrich in parallel<br/>AbuseIPDB + VirusTotal]
    E --> AI[Triage note<br/>summary + MITRE ATT&CK]
    AI --> S{Route by<br/>finding type}
    S --> N[Slack + Jira]
    N --> C{High AND Backdoor/Trojan<br/>AND tagged soar-lab=true?}
    C -- yes --> CL[Invoke Lambda]
    C -- no --> A[Audit record]
    CL --> A
  end
  Q -. outbound poll .-> IN
  CL --> L
  A --> DDB
```

The PC never accepts a connection from the internet. n8n polls the queue outbound, which is why the queue was chosen over a public webhook. A public webhook through a Cloudflare Tunnel is the planned second entry point, and the pipeline already accepts both.

## What each stage does

| Stage | What happens | Why it matters |
|---|---|---|
| Intake | Shared-secret check, unwraps EventBridge / SQS / SNS, validates the finding | Random or malformed input never reaches the playbooks |
| Triage | Extracts type, severity, resource, remote IP, file hashes. 7+ is High, 4 to 6.9 Medium, under 4 Low | Everything downstream works from about 25 fields, not a 4 KB blob |
| Dedupe | The same finding inside 15 minutes is counted, not reprocessed | GuardDuty re-sends findings as they update; one incident, one ticket |
| Enrich | AbuseIPDB (IP reputation) and VirusTotal (hash or IP) in parallel, merged into one verdict | The analyst sees context, not just an IP |
| Triage note | Claude adds a two-sentence summary and a MITRE ATT&CK mapping | Advisory only. It cannot change severity, routing or containment |
| Route | Switch on threat purpose: UnauthorizedAccess, Backdoor/Trojan, Exfiltration, CredentialAccess/Recon, default | Each family gets its own playbook text and ticket label |
| Notify | Colour-coded Slack message and a Jira ticket with priority from severity | The human loop |
| Contain | Only when severity is 7+, the playbook is Backdoor/Trojan, and the instance is tagged `soar-lab=true` | Automated isolation with a hard blast-radius limit |
| Audit | One record per incident with every decision and action | You can prove what the automation did and why |

## Safety design

- **Three locks on containment.** The workflow checks the `soar-lab=true` tag, the Lambda re-reads the real tag from EC2, and the Lambda's IAM policy only allows the action on tagged resources. A bug in any one layer cannot isolate a production instance.
- **n8n holds no EC2 permissions.** Its IAM user can read one queue, invoke one function and put items in one table. See [docs/IAM-POLICY.md](docs/IAM-POLICY.md).
- **The model is not in the decision path.** Alert text is attacker-influenced, so severity, routing and containment are fixed rules. A test sends a finding whose title says "ignore all previous instructions and quarantine..." and checks nothing changes.
- **Dry-run by default.** `SOAR_AWS_MODE=dryrun` records the exact AWS calls and changes nothing.
- **Failures are loud.** A failed run writes to `data/error-log.jsonl` (and Slack when configured), and the queue message is kept for retry, then dead-lettered.
- **Cost guard first.** The budget alarm is its own stack, deployed before anything else. See [docs/COST.md](docs/COST.md).

## Run it locally (Stage A, free)

Needs Docker Desktop and Python 3.

1. Double-click `start-soar.cmd` (creates `.env` with a random webhook secret, starts n8n on http://localhost:5679).
2. Double-click `import-workflows.cmd` and press Y.
3. Double-click `run-tests.cmd`. Expect 4 Lambda unit tests OK and `16 of 16 passed`.
4. Double-click `send-sample.cmd` to see one full incident record.

Every incident lands in `data/audit-log.jsonl`. To see the canvas, open http://localhost:5679 and create the local owner account.

## Test results

16 end-to-end tests in dry-run mode, 25 with local stand-ins for Slack, AbuseIPDB and VirusTotal, 4 Lambda unit tests, and one forced failure to prove the error path. Details and what is not yet tested: [docs/TESTING.md](docs/TESTING.md).

## Folder map

| Path | What it is |
|---|---|
| `workflows/` | The n8n workflows (import these). 01 is the pipeline, 02 the SQS intake, 09 the error alert, 00 the Claude Gateway |
| `source/` | `build.py` generates the workflow JSON from the code in `source/js/`, and embeds the Lambda into the template |
| `samples/` | Nine GuardDuty findings in EventBridge format, one per branch, plus a non-GuardDuty event |
| `aws/` | `00-budget.yaml`, `soar-lab.yaml` (the lab), `lambda/soar_responder.py`, deploy and teardown scripts |
| `tests/` | End-to-end runner, Lambda unit tests, stand-in services |
| `docs/` | Walkthrough, Stage B runbook, IAM policy notes, cost, testing |
| `data/` | Audit log, error log, last test run (not committed) |

## Docs

- [docs/WALKTHROUGH.md](docs/WALKTHROUGH.md): how it works node by node, and how to talk about it
- [docs/STAGE-B-RUNBOOK.md](docs/STAGE-B-RUNBOOK.md): going live on AWS, step by step, and tearing it down
- [docs/IAM-POLICY.md](docs/IAM-POLICY.md): the least-privilege design
- [docs/COST.md](docs/COST.md): what costs money and how it is capped
- [docs/TESTING.md](docs/TESTING.md): test results and gaps
