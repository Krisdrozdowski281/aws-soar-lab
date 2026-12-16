# IAM: least privilege by design

Two identities, both created by `aws/soar-lab.yaml`. Neither is ever the root user.

## 1. `soar-lab-n8n` (the IAM user n8n signs in as)

| Permission | On | Why |
|---|---|---|
| `sqs:ReceiveMessage`, `sqs:DeleteMessage` | the `soar-lab-findings` queue only | collect findings |
| `lambda:InvokeFunction` | the `soar-lab-responder` function only | ask for containment |
| `dynamodb:PutItem` | the `soar-lab-incidents` table only | write audit items |

It has **no EC2 permission at all**. If the PC running n8n were compromised, the attacker could read lab findings, add audit rows, and ask the Lambda to isolate an instance, and the Lambda would still refuse anything not tagged `soar-lab=true`. It cannot read the audit table back, cannot list or describe anything, and cannot touch IAM.

The access key is created by hand after deploy (it is deliberately not a stack output, so the secret never appears in CloudFormation) and stored only in n8n's encrypted credential store.

## 2. `soar-lab-responder-role` (the Lambda's role)

| Statement | Action | Limited to |
|---|---|---|
| ReadInstances | `ec2:DescribeInstances` | all instances (AWS does not support resource limits on Describe calls) |
| IsolateOnlyLabInstances | `ec2:ModifyInstanceAttribute`, `ec2:CreateTags` | instances where `aws:ResourceTag/soar-lab = true` |
| OnlyIntoTheQuarantineGroup | `ec2:ModifyInstanceAttribute` | the one quarantine security group |
| SnapshotOnlyLabVolumes | `ec2:CreateSnapshot` | volumes tagged `soar-lab = true` |
| SnapshotsMustCarryTheLabTag | `ec2:CreateSnapshot` | snapshots created with the request tag `soar-lab = true` |
| TagSnapshotsOnlyWhenCreatingThem | `ec2:CreateTags` | snapshots, only as part of `CreateSnapshot` |
| Logs | write its own log group | |

What it cannot do: stop, start or terminate instances, change any security group's rules, move an instance into any group other than quarantine, delete snapshots, or act on anything untagged.

## Three locks on one action

1. The n8n workflow checks the tag reported in the finding.
2. The Lambda reads the instance's real tags from EC2 and refuses if `soar-lab` is not `true`.
3. IAM denies the call if the instance is not tagged, even if 1 and 2 were both wrong.

Lock 3 is the one that matters, because it holds even if the code has a bug. A Stage B test deliberately invokes the Lambda against an untagged instance to show the refusal.

## Known limits (worth saying in an interview before you are asked)

- **Tag-based control is only as strong as control of tagging.** Anyone who can add `soar-lab=true` to an instance brings it into scope. In a real account, restrict `ec2:CreateTags` for that key with an SCP or permission boundary.
- **A long-lived access key on a PC is the weakest link.** It is acceptable for a lab because the key can do so little. In production use IAM Roles Anywhere or run the orchestrator inside AWS with a role.
- **Changing security groups does not always cut connections that are already open.** Security groups track connections, and tracked flows can survive a rule change. Real playbooks pair the group swap with a network ACL deny or by detaching the network interface. Confirm the current behaviour in the AWS security group connection tracking docs before stating it as fact.
- **Isolation is not reversal-proof.** The original groups are saved in the `IR-OriginalSGs` tag, and release is a deliberate manual step (not automated, so the role does not need the right to attach arbitrary groups).
