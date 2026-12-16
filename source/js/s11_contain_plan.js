// SOAR · containment decision. Fixed rules only:
//   1. severity 7 or higher, AND
//   2. the playbook allows isolation (Backdoor / Trojan), AND
//   3. the resource is an EC2 instance tagged soar-lab=true.
// Rule 3 is enforced three times: here, in the Lambda, and in the Lambda's IAM policy.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $input.first().json;
const mode = String(E('SOAR_AWS_MODE', 'dryrun')).toLowerCase() === 'live' ? 'live' : 'dryrun';
const labId = String(E('SOAR_LAB_INSTANCE_ID', ''));
let decision = 'contain', reason = '';
// GuardDuty sample findings use made-up instance ids; in the lab they stand in for the one test instance.
let target = t.instance_id, mapped = false;
if (t.is_sample && labId && t.instance_id) { target = labId; mapped = true; }
if (t.severity < 7) { decision = 'not_required'; reason = `severity ${t.severity} is below 7`; }
else if (!t.containment_allowed) { decision = 'not_required'; reason = `playbook "${t.playbook}" notifies only, isolation is reserved for Backdoor/Trojan findings`; }
else if (t.resource_type !== 'Instance' || !t.instance_id) { decision = 'not_required'; reason = 'affected resource is not an EC2 instance'; }
else if (!mapped && t.instance_tags['soar-lab'] !== 'true') { decision = 'refused'; reason = `instance ${t.instance_id} is not tagged soar-lab=true, automatic isolation is limited to lab instances`; }
else if (!/^i-[0-9a-f]{8,17}$/.test(target)) { decision = 'refused'; reason = 'instance id is malformed'; }
const payload = { action: 'contain', instance_id: target, incident_id: t.incident_id, finding_id: t.finding_id, finding_type: t.finding_type };
const planned_calls = decision !== 'contain' ? [] : [
  `lambda:Invoke ${E('SOAR_LAMBDA_NAME', 'soar-lab-responder')} ${JSON.stringify(payload)}`,
  `  ec2:DescribeInstances ${target} (Lambda re-checks tag soar-lab=true and saves the original security groups)`,
  `  ec2:CreateTags ${target} IR-Status=Quarantined IR-Incident=${t.incident_id} IR-OriginalSGs=<saved>`,
  `  ec2:ModifyInstanceAttribute ${target} Groups=[quarantine-sg] (no inbound, no outbound)`,
  `  ec2:CreateSnapshot for each attached EBS volume, tagged IR-Incident=${t.incident_id} IR-Finding=${t.finding_id}`,
];
return [{ json: Object.assign({}, t, { containment: { decision, reason, mode, target_instance_id: decision === 'contain' ? target : null, sample_mapped_to_lab_instance: mapped, planned_calls },
  lambda_payload: payload,
  lambda_url: `https://lambda.${t.region}.amazonaws.com/2015-03-31/functions/${encodeURIComponent(E('SOAR_LAMBDA_NAME', 'soar-lab-responder'))}/invocations`,
  contain_live: decision === 'contain' && mode === 'live' }) }];
