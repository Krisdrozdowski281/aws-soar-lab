# Walkthrough: how the SOAR lab works and how to talk about it

Read this with workflow **SOAR 1 · GuardDuty incident response** open at http://localhost:5679, and run `D:\Dev Files\Cybersecurity\aws-soar-lab\send-sample.cmd` so you have a real execution to click through.

## The idea in one paragraph

A SOC gets more alerts than people can read. A SOAR takes the repetitive first ten minutes of every alert (work out what it is, look up the IP, tell someone, open a ticket, and for the clear-cut dangerous cases, contain it) and does them the same way every time, in seconds, with a record. The analyst starts from a ticket that already has context, instead of from a raw alert.

## Terms

| Term | Meaning here |
|---|---|
| GuardDuty | AWS's threat detection service. It reads CloudTrail, VPC flow logs and DNS logs and produces **findings** |
| Finding type | `ThreatPurpose:ResourceType/ThreatFamily`, for example `Backdoor:EC2/C&CActivity.B`. The part before the colon drives the routing |
| EventBridge | AWS's event bus. A rule matches `source = aws.guardduty` and forwards each finding |
| SQS | A queue. EventBridge puts findings in, n8n takes them out. If n8n is off, findings wait |
| Playbook | The fixed response for one kind of finding |
| Containment | Stopping the damage. Here: move the instance into a security group that allows nothing |
| IOC | Indicator of compromise: an IP address or file hash you can look up |
| MITRE ATT&CK | The standard catalogue of attacker tactics and techniques (for example T1110 Brute Force) |

## Node by node

**1. Alert webhook → Verify and unwrap → Valid finding?**
The only way in. The caller must send the `X-Soar-Secret` header, compared in constant time. The node then peels off whatever wrapper the event arrived in (EventBridge, SQS, SNS) and checks it is really a GuardDuty finding with a sane id, type and severity. Anything else gets a 401 or 400 and the run ends.
*Why:* a webhook that accepts anything is an open door. Validation at the edge means every later node can trust its input shape.

**2. Triage: extract fields**
Turns a 4 KB finding into about 25 fields: type, threat purpose, severity and label (7+ High, 4 to 6.9 Medium, under 4 Low), the affected resource, the instance's tags, the remote IP, any file hashes, counts and timestamps, and a link back to the console.
*Why:* normalising once means the Slack message, the ticket, the containment rule and the audit record all read the same fields.

**3. Dedupe → New incident?**
GuardDuty updates a finding each time the activity repeats and sends it again. The node remembers finding ids for 15 minutes (n8n workflow static data) and answers `duplicate` for repeats.
*Why:* without this, one SSH brute force becomes 200 tickets. It also runs before the paid steps, so a flood cannot burn enrichment quota or Claude credit.

**4. Plan enrichment → AbuseIPDB / VirusTotal (parallel) → Merge lookups → Enrichment summary**
Two lookups run side by side and a Merge node joins them. AbuseIPDB gives a 0 to 100 abuse score for the IP. VirusTotal says how many engines flag the file hash, or the IP when there is no hash. Private IPs are skipped. The summary reduces both to one verdict: malicious, suspicious, clean or unknown.
With no API key the node returns a recorded sample marked `[MOCK]`. A failed lookup becomes `unknown` and the incident carries on.
*Why:* enrichment is what turns "an IP connected" into "an IP with 1,400 abuse reports connected". It must never be a single point of failure.

**5. Build triage request → Claude Gateway → Read triage note**
Claude gets the normalised facts and returns strict JSON: MITRE tactic and technique, false-positive likelihood, a two-sentence summary and a recommended action. The gateway enforces the JSON schema and a spend cap. Before the API key exists, and whenever Claude fails, a rule-based note is used instead.
*Why it is advisory only:* the finding contains text an attacker can influence (hostnames, user agents, bucket names). If the model decided containment, that text could try to talk it into isolating something or into doing nothing. So the model writes the summary, and rules make the decisions.

**6. Route by finding type → Playbook nodes**
A Switch node on the threat purpose: UnauthorizedAccess, Backdoor/Trojan, Exfiltration, CredentialAccess/Recon, and a default. Each playbook node sets the playbook name, the response steps, the Jira label, and whether isolation is allowed. Only Backdoor/Trojan allows it.

**7. Build Slack and Jira → send if configured → Notification results**
Builds a colour-coded Slack message and a Jira ticket with priority mapped from severity. All alert text is escaped, so nobody can plant an `@channel` or a fake link through a finding. With no Slack or Jira configured, both are still built and kept in the audit record.

**8. Decide containment → Lambda → Containment result**
Three conditions, all required: severity 7 or more, playbook allows isolation, and the resource is an EC2 instance tagged `soar-lab=true`. If they hold, n8n invokes one Lambda, which re-checks the tag, records the original security groups in a tag, swaps the instance into `quarantine-sg` (no inbound, no outbound), and snapshots every attached volume. In dry-run mode the node records the exact calls instead.
*Why a Lambda and not direct EC2 calls from n8n:* the machine running n8n then needs no EC2 permissions at all. The powerful action lives in AWS behind a narrow, auditable function.
*Why quarantine instead of stop or terminate:* stopping loses memory, terminating loses the disk. Isolation stops the spread and keeps the evidence.

**9. Build audit record → DynamoDB → Append audit log → Respond**
One record per incident with every decision, and an `actions` list such as `triaged:High, routed:malware_backdoor, enriched:malicious, slack:sent, jira:created:SOAR-12, containment:contained`. It goes to DynamoDB in live mode and always to `data/audit-log.jsonl`. CloudTrail separately records what the Lambda actually did, so the audit trail does not rely on the automation describing itself honestly.

**SOAR 2 · SQS intake** collects findings from the queue each minute, posts each to workflow 1, and deletes a message only after a `processed` or `duplicate` answer. A failed finding stays on the queue and, after three tries, moves to the dead-letter queue.

**SOAR 9 · Error alert** runs whenever a workflow fails and writes to `data/error-log.jsonl` and Slack.

## Design decisions you can defend

| Decision | The trade-off |
|---|---|
| Queue first, webhook later | The queue needs no inbound access and buffers when n8n is down, but adds up to a minute. The webhook is instant and needs a hardened public endpoint |
| Rules decide, the model advises | Less clever, but predictable and not steerable by attacker-controlled text |
| Auto-isolate only one finding family | Fewer automated wins, far fewer automated mistakes. Exfiltration and credential findings need a human to judge scope |
| Tag-scoped IAM | A bug cannot reach beyond the lab. The limit is that whoever controls tagging controls scope |
| Dry-run mode | Every change to the pipeline can be tested without touching AWS |
| Dedupe before paid steps | Protects quotas and budget during an alert flood |
| No Security Hub, no NAT gateway | Keeps the lab near zero cost. Both are easy to justify adding in a real environment |

## Questions you should expect

- *What happens if n8n is down?* Findings wait on the queue for four days. Nothing is lost.
- *What if the Lambda fails half way?* The instance is tagged before the group swap, so the original groups are always recorded. The audit record says `containment:failed` and the error workflow alerts.
- *How do you release an instance?* By hand, from the `IR-OriginalSGs` tag, after investigation. It is deliberately not automated.
- *What would you change for production?* Run the orchestrator inside AWS with a role instead of an access key, restrict who can set the scope tag, add a network ACL deny alongside the group swap, send the audit trail to a write-once store, add metrics on time-to-triage, and put a human approval step in front of containment for anything outside a known-safe class.
- *How do you know it works?* `docs/TESTING.md`: every branch has a test, including the refusals and an attempted prompt injection.

## Honest limits of this lab

- It is driven by GuardDuty sample findings, not real attacks.
- One account, one region.
- Mock threat intel until API keys are added.
- The dedupe memory lives inside n8n, so it resets if the workflow is re-imported.
