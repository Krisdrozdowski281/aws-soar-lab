# Stage B runbook: going live on AWS

**Do not start this until you have decided to spend a small amount on AWS.** Expected cost is well under £1 for a week (see `D:\Dev Files\Cybersecurity\aws-soar-lab\docs\COST.md`). Allow about an hour.

Everything here is reversible with `D:\Dev Files\Cybersecurity\aws-soar-lab\aws\teardown.cmd`.

## 0. Before you start

- An AWS account you control, with MFA on the root user. Do not use the root user for anything below.
- An admin identity for deploying (an IAM Identity Center user or an IAM admin user), signed in to the AWS CLI. The keys currently saved on this PC are rejected by AWS, so run `aws configure` (or `aws configure sso`) with fresh ones.
- Check it works. This must print an ARN that does not end in `:root`:

```
aws sts get-caller-identity --query Arn --output text
```

## 1. Free accounts for the integrations

| Service | Where | What you need |
|---|---|---|
| Slack | https://api.slack.com/apps → Create New App → Incoming Webhooks → add to a channel such as `#soc-alerts` | the webhook URL |
| Jira | https://www.atlassian.com/software/jira/free → create a site and a project with key `SOAR` | site URL, your email, an API token from https://id.atlassian.com/manage-profile/security/api-tokens |
| AbuseIPDB | https://www.abuseipdb.com/register | API key (free tier: 1,000 checks a day) |
| VirusTotal | https://www.virustotal.com/gui/join-us | API key (free tier: 500 lookups a day, 4 a minute, non-commercial use) |

Put them in `D:\Dev Files\Cybersecurity\aws-soar-lab\.env`:

```
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
JIRA_BASE_URL=https://yourname.atlassian.net
JIRA_PROJECT_KEY=SOAR
ABUSEIPDB_API_KEY=...
VIRUSTOTAL_API_KEY=...
```

Then double-click `D:\Dev Files\Cybersecurity\aws-soar-lab\restart-soar.cmd`. These already work in Stage A, before any AWS step: run `D:\Dev Files\Cybersecurity\aws-soar-lab\send-sample.cmd` and a real Slack message should arrive.

## 2. Deploy

Double-click `D:\Dev Files\Cybersecurity\aws-soar-lab\aws\deploy-stage-b.cmd`. It shows which AWS identity it will use, asks for the budget alert email, then deploys two stacks:

1. `soar-lab-budget`: the cost alarm. Confirm the subscription email AWS sends you.
2. `soar-lab` in `eu-west-2` (London): GuardDuty, the EventBridge rule, the queue, the audit table, the private lab network, one t3.micro lab instance, the quarantine group, the Lambda and the `soar-lab-n8n` user.

If GuardDuty is already on in that account and region, the deploy fails on the detector. Re-run with `--parameter-overrides EnableGuardDuty=false` added to the second command.

It ends by printing the outputs you need next.

## 3. Create the n8n access key

```
aws iam create-access-key --user-name soar-lab-n8n
```

Copy the two values straight into n8n (next step). Do not save them anywhere else.

## 4. Connect n8n

1. Open http://localhost:5679 → **Credentials → Add credential → AWS**. Region `eu-west-2`, paste the access key and secret. Name it `AWS SOAR lab`.
2. **Add credential → Jira Software Cloud API**: your email, the API token, the site URL. Name it `Jira SOAR lab`.
3. Open workflow **SOAR 1** and pick the credential on: `Lambda: quarantine and snapshot`, `DynamoDB: put audit item` (AWS), and `Jira: create ticket` (Jira). Save and publish.
4. Open workflow **SOAR 2 · SQS intake** and pick the AWS credential on `SQS: receive` and `SQS: delete message`. Save. Do not publish yet.
5. In `D:\Dev Files\Cybersecurity\aws-soar-lab\.env` set the values printed by the deploy:

```
SOAR_AWS_MODE=live
SOAR_SQS_QUEUE_URL=https://sqs.eu-west-2.amazonaws.com/<account>/soar-lab-findings
SOAR_LAB_INSTANCE_ID=i-...
```

6. Double-click `D:\Dev Files\Cybersecurity\aws-soar-lab\restart-soar.cmd`, then publish workflow **SOAR 2**.

Do not run `import-workflows.cmd` again after this: it overwrites the credential picks.

## 5. Fire real sample findings

```
aws guardduty list-detectors --region eu-west-2 --query DetectorIds[0] --output text
```

```
aws guardduty create-sample-findings --region eu-west-2 --detector-id <detector id> --finding-types "UnauthorizedAccess:EC2/SSHBruteForce" "Backdoor:EC2/C&CActivity.B" "Trojan:EC2/BlackholeTraffic" "Exfiltration:S3/AnomalousBehavior" "Recon:EC2/PortProbeUnprotectedPort" "CryptoCurrency:EC2/BitcoinTool.B"
```

Findings reach EventBridge within about five minutes, and n8n collects them within a minute after that.

## 6. What to check and screenshot

| Proof | Where |
|---|---|
| Six Slack messages, colour-coded | your Slack channel |
| Six Jira tickets with priority and labels | your Jira project |
| The Backdoor finding isolated the lab instance | EC2 console: instance `soar-lab-target` now has only `quarantine-sg` and tags `IR-Status=Quarantined`, `IR-Incident`, `IR-OriginalSGs` |
| Forensic snapshot | EC2 console → Snapshots, tagged with the incident and finding ids |
| Audit items | DynamoDB console → `soar-lab-incidents` |
| Independent record | CloudTrail → Event history → filter user name `soar-lab-responder` for `ModifyInstanceAttribute` and `CreateSnapshot` |
| The n8n canvas with a green run | http://localhost:5679 → workflow SOAR 1 → Executions |
| The guardrail holding | see below |

**Guardrail test.** This asks the Lambda to isolate an instance id that is not the lab instance. It must answer `refused` or `instance not found`:

```
aws lambda invoke --region eu-west-2 --function-name soar-lab-responder --cli-binary-format raw-in-base64-out --payload "{\"action\":\"contain\",\"instance_id\":\"i-0123456789abcdef0\",\"incident_id\":\"IR-20261216-guardtest\",\"finding_id\":\"guardtest\"}" out.json
```

## 7. Tear down

Double-click `D:\Dev Files\Cybersecurity\aws-soar-lab\aws\teardown.cmd`. It deletes the snapshots, the access key and the stack (which turns GuardDuty off), then lists anything left. Set `SOAR_AWS_MODE=dryrun` in `.env` again and delete the `AWS SOAR lab` credential in n8n.

Leave the budget stack in place. It costs nothing and keeps watching.

## Later upgrade: public webhook through a Cloudflare Tunnel

The pipeline already accepts EventBridge events posted to `/webhook/soar-guardduty` with the `X-Soar-Secret` header. The upgrade adds an EventBridge API destination (with the secret as a connection header) pointing at a tunnel hostname that exposes only that one path. It is the more common pattern and it delivers in seconds, at the price of a public entry point that then needs a WAF rule and rate limiting. Keep the queue as the fallback target.
