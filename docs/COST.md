# Cost

**Stage A costs nothing.** It runs on your PC and calls no paid service.

## Stage B (live AWS)

These are estimates from AWS's published pricing model. **Check the current pricing pages before deploying**, because free allowances change and depend on when the account was opened.

| Item | Expected cost in the lab | Note |
|---|---|---|
| GuardDuty | £0 during the 30-day free trial | Billed by data volume afterwards. **Turn it off when done** (the teardown does this) |
| EventBridge rule, AWS-service events | £0 | AWS service events on the default bus are not charged |
| SQS | £0 | A few hundred requests a day against a monthly free allowance of 1 million |
| Lambda | £0 | A handful of invocations |
| DynamoDB on-demand | Pennies at most | A few small items |
| EC2 t3.micro lab instance | About 1p an hour if not covered by free tier or credits | Deleted by teardown. Do not leave it running for weeks |
| EBS volume and snapshots | Pennies | 8 GB volume, incremental snapshots, deleted by teardown |
| CloudWatch Logs | £0 | Tiny volume, 14-day retention |
| Security Hub | Not deployed | Left out on purpose, see below |

A week of lab use should total **well under £1**. The budget alarm emails at 20% and 80% of 6 USD (about £5), and when the forecast passes 100%.

## Decisions that keep it cheap

- **Budget first, as its own stack**, so it exists before anything that can cost money.
- **Security Hub is not in the template.** Its security standards need AWS Config recording, which is billed per recorded item and is the classic surprise on a lab bill. GuardDuty findings reach EventBridge directly, so the pipeline does not need it. It can be added for a demo and removed the same day.
- **No CloudTrail trail.** The account's free 90-day event history already records every call the Lambda and n8n user make. A trail would add an S3 bucket to manage.
- **No NAT gateway, no public IP, no internet gateway.** The lab VPC is private only. A NAT gateway alone would cost more than the rest of the lab put together.
- **`teardown.cmd`** deletes snapshots, the n8n access key and the whole stack, then lists anything left.

## Claude triage notes

Optional. One Haiku call per incident, a fraction of a penny each. The gateway has its own lab cap (`CLAUDE_HARD_STOP_USD=4`) and a daily call limit. Dedupe runs before the Claude step, so an alert flood cannot burn credit.
