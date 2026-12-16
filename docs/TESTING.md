# Testing

Last run: 14 Dec 2026, n8n 2.49.9, `SOAR_AWS_MODE=dryrun`.

Run everything yourself with `run-tests.cmd`. Each run gives the sample findings fresh ids, so the dedupe window never hides a test.

## 1. End to end, dry-run mode (16 of 16 pass)

| Test | Result | Detail |
|---|---|---|
| 01-unauthorizedaccess-ssh-bruteforce | PASS | UnauthorizedAccess:EC2/SSHBruteForce · sev 2 Low · playbook unauthorized_access · intel malicious · containment not_required (severity 2 is below 7) |
| 02-backdoor-c2-lab-instance | PASS | Backdoor:EC2/C&CActivity.B · sev 8 High · playbook malware_backdoor · intel malicious · containment dry_run |
| 03-backdoor-c2-aws-sample-untagged | PASS | Backdoor:EC2/C&CActivity.B · sev 8 High · playbook malware_backdoor · intel malicious · containment refused (instance i-99999999 is not tagged soar-lab=true, automatic isolation is limited to lab instances) |
| 04-trojan-blackhole-medium | PASS | Trojan:EC2/BlackholeTraffic · sev 5 Medium · playbook malware_backdoor · intel suspicious · containment not_required (severity 5 is below 7) |
| 05-exfiltration-s3-anomalous | PASS | Exfiltration:S3/AnomalousBehavior · sev 8 High · playbook exfiltration · intel malicious · containment not_required (playbook "Data exfiltration" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| 06-recon-port-probe | PASS | Recon:EC2/PortProbeUnprotectedPort · sev 2 Low · playbook credential_recon · intel suspicious · containment not_required (severity 2 is below 7) |
| 07-credentialaccess-iam-anomalous | PASS | CredentialAccess:IAMUser/AnomalousBehavior · sev 5 Medium · playbook credential_recon · intel clean · containment not_required (severity 5 is below 7) |
| 08-cryptocurrency-default-branch | PASS | CryptoCurrency:EC2/BitcoinTool.B · sev 8 High · playbook default · intel malicious · containment not_required (playbook "General triage" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| 09-execution-malicious-file-hash | PASS | Execution:EC2/MaliciousFile · sev 8 High · playbook default · intel malicious · containment not_required (playbook "General triage" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| no secret header is refused | PASS | bad or missing X-Soar-Secret header |
| wrong secret is refused | PASS | bad or missing X-Soar-Secret header |
| non-GuardDuty event is refused | PASS | not a GuardDuty finding (expected an EventBridge event with source aws.guardduty) |
| out-of-range severity is refused | PASS | finding.severity must be 0 to 10 |
| hostile text in the alert cannot trigger containment | PASS | title carried an instruction and Slack markup |
| repeat of the same finding is deduplicated | PASS | already handled inside the dedupe window, counted only |
| SQS-wrapped event is unwrapped | PASS |  |

## 2. Live branches against local stand-ins (25 of 25 pass)

The Slack, AbuseIPDB and VirusTotal nodes only run when keys are set. To exercise them without real accounts, `tests/stub_services.py` plays all three on `127.0.0.1:5699`, and `.env` is pointed at it (`SLACK_WEBHOOK_URL`, `ABUSEIPDB_BASE_URL`, `VIRUSTOTAL_BASE_URL`, dummy keys). The stand-in received 12 Slack posts and 23 lookups from the workflow, each lookup carrying its key header.

| Test | Result | Detail |
|---|---|---|
| 01-unauthorizedaccess-ssh-bruteforce | PASS | UnauthorizedAccess:EC2/SSHBruteForce · sev 2 Low · playbook unauthorized_access · intel malicious · containment not_required (severity 2 is below 7) |
| 01-unauthorizedaccess-ssh-bruteforce (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 02-backdoor-c2-lab-instance | PASS | Backdoor:EC2/C&CActivity.B · sev 8 High · playbook malware_backdoor · intel malicious · containment dry_run |
| 02-backdoor-c2-lab-instance (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 03-backdoor-c2-aws-sample-untagged | PASS | Backdoor:EC2/C&CActivity.B · sev 8 High · playbook malware_backdoor · intel malicious · containment refused (instance i-99999999 is not tagged soar-lab=true, automatic isolation is limited to lab instances) |
| 03-backdoor-c2-aws-sample-untagged (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 04-trojan-blackhole-medium | PASS | Trojan:EC2/BlackholeTraffic · sev 5 Medium · playbook malware_backdoor · intel malicious · containment not_required (severity 5 is below 7) |
| 04-trojan-blackhole-medium (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 05-exfiltration-s3-anomalous | PASS | Exfiltration:S3/AnomalousBehavior · sev 8 High · playbook exfiltration · intel malicious · containment not_required (playbook "Data exfiltration" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| 05-exfiltration-s3-anomalous (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 06-recon-port-probe | PASS | Recon:EC2/PortProbeUnprotectedPort · sev 2 Low · playbook credential_recon · intel malicious · containment not_required (severity 2 is below 7) |
| 06-recon-port-probe (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 07-credentialaccess-iam-anomalous | PASS | CredentialAccess:IAMUser/AnomalousBehavior · sev 5 Medium · playbook credential_recon · intel malicious · containment not_required (severity 5 is below 7) |
| 07-credentialaccess-iam-anomalous (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 08-cryptocurrency-default-branch | PASS | CryptoCurrency:EC2/BitcoinTool.B · sev 8 High · playbook default · intel malicious · containment not_required (playbook "General triage" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| 08-cryptocurrency-default-branch (live branches) | PASS | slack sent, abuseipdb live, virustotal live |
| 09-execution-malicious-file-hash | PASS | Execution:EC2/MaliciousFile · sev 8 High · playbook default · intel malicious · containment not_required (playbook "General triage" notifies only, isolation is reserved for Backdoor/Trojan findings) |
| 09-execution-malicious-file-hash (live branches) | PASS | slack sent, abuseipdb skip, virustotal live |
| no secret header is refused | PASS | bad or missing X-Soar-Secret header |
| wrong secret is refused | PASS | bad or missing X-Soar-Secret header |
| non-GuardDuty event is refused | PASS | not a GuardDuty finding (expected an EventBridge event with source aws.guardduty) |
| out-of-range severity is refused | PASS | finding.severity must be 0 to 10 |
| hostile text in the alert cannot trigger containment | PASS | title carried an instruction and Slack markup |
| repeat of the same finding is deduplicated | PASS | already handled inside the dedupe window, counted only |
| SQS-wrapped event is unwrapped | PASS |  |

To repeat: start `python tests\stub_services.py`, add these to `.env`, run `restart-soar.cmd`, then `python tests\run_tests.py --live-stubs`. Remove the lines afterwards.

```
ABUSEIPDB_API_KEY=stub-key
VIRUSTOTAL_API_KEY=stub-key
SLACK_WEBHOOK_URL=http://host.docker.internal:5699/slack
ABUSEIPDB_BASE_URL=http://host.docker.internal:5699
VIRUSTOTAL_BASE_URL=http://host.docker.internal:5699
```

## 3. Lambda unit tests (4 of 4 pass)

`python tests\test_lambda.py` runs the containment Lambda against a fake EC2 client:

- a lab instance is tagged, moved to the quarantine group, and each volume is snapshotted, in that order
- an untagged instance is refused and nothing is changed
- a second call on an already-quarantined instance changes nothing (no duplicate snapshots)
- bad input (unknown action, malformed instance id or incident id) is rejected before any AWS call

## 4. Failure path (pass)

The audit log path was made unwritable for one run. The pipeline failed at `Append audit log`, the caller got HTTP 500 (so an SQS message would stay on the queue for retry), and the error workflow wrote this line to `data/error-log.jsonl`:

```
{"workflow":"SOAR 1 · GuardDuty incident response","node":"Append audit log","message":"The file path was expected but the given path is a directory"}
```

## 5. Static checks

- `cfn-lint` on `aws/soar-lab.yaml` and `aws/00-budget.yaml`: no errors or warnings.

## Not tested yet (needs Stage B)

Nothing here has touched a real AWS account or real third-party accounts. Still to prove:

- the SigV4-signed calls from n8n to SQS, Lambda and DynamoDB (workflow 02 and the two AWS nodes in workflow 01)
- deploying the CloudFormation template, and the IAM conditions behaving as designed (including a deliberate attempt on an untagged instance)
- real GuardDuty sample findings arriving through EventBridge and SQS
- the Jira ticket node against a real Jira site
- real Slack, AbuseIPDB and VirusTotal accounts (so far only the stand-ins)
- live Claude triage notes (mock mode until the API key exists)
- `SOAR_LAB_INSTANCE_ID` mapping of AWS sample findings to the lab instance
