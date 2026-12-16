// SOAR · triage: pull out the few fields the rest of the pipeline needs and drop the rest.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const inp = $input.first().json;
const f = inp.finding;
const sev = Number(f.severity);
// GuardDuty scores 0 to 10. Handover mapping: 7+ High, 4 to 6.9 Medium, under 4 Low.
const severity_label = sev >= 7 ? 'High' : sev >= 4 ? 'Medium' : 'Low';
const threat_purpose = f.type.split(':')[0];                       // e.g. Backdoor
const res = f.resource || {};
const inst = res.instanceDetails || {};
const tags = {};
for (const t of (inst.tags || [])) if (t && t.key) tags[String(t.key)] = String(t.value ?? '');
const svc = f.service || {};
const act = svc.action || {};
const remote = (act.networkConnectionAction && act.networkConnectionAction.remoteIpDetails)
  || (act.awsApiCallAction && act.awsApiCallAction.remoteIpDetails)
  || (act.portProbeAction && (act.portProbeAction.portProbeDetails || [])[0] && act.portProbeAction.portProbeDetails[0].remoteIpDetails)
  || (act.kubernetesApiCallAction && act.kubernetesApiCallAction.remoteIpDetails)
  || (act.rdsLoginAttemptAction && act.rdsLoginAttemptAction.remoteIpDetails)
  || null;
const remote_ip = remote && /^\d{1,3}(\.\d{1,3}){3}$/.test(String(remote.ipAddressV4 || '')) ? remote.ipAddressV4 : null;
const isPrivate = ip => /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip || '');

// File hashes only appear on GuardDuty Malware Protection findings.
const hashes = [];
const names = (((svc.ebsVolumeScanDetails || {}).scanDetections || {}).threatDetectedByName || {}).threatNames || [];
for (const n of names) for (const p of (n.filePaths || [])) if (/^[a-fA-F0-9]{32,64}$/.test(String(p.hash || ''))) hashes.push({ hash: p.hash.toLowerCase(), file: p.filePath || p.fileName || '', threat: n.name || '' });

const region = String(f.region || E('SOAR_AWS_REGION', 'eu-west-2'));
let resource = res.resourceType || 'Unknown';
if (inst.instanceId) resource = 'EC2 instance ' + inst.instanceId;
else if (res.accessKeyDetails && res.accessKeyDetails.userName) resource = 'IAM ' + (res.accessKeyDetails.userType || 'user') + ' ' + res.accessKeyDetails.userName;
else if ((res.s3BucketDetails || [])[0]) resource = 'S3 bucket ' + res.s3BucketDetails[0].name;

const day = String(inp.received_at).slice(0, 10).replace(/-/g, '');
return [{ json: {
  incident_id: 'IR-' + day + '-' + f.id.slice(0, 8),
  finding_id: f.id,
  finding_type: f.type,
  threat_purpose,
  severity: sev,
  severity_label,
  title: String(f.title || f.type).slice(0, 300),
  description: String(f.description || '').slice(0, 600),
  account_id: String(f.accountId || ''),
  region,
  resource_type: res.resourceType || 'Unknown',
  resource,
  instance_id: inst.instanceId || null,
  instance_tags: tags,
  remote_ip,
  remote_ip_private: remote_ip ? isPrivate(remote_ip) : false,
  remote_country: remote && remote.country ? remote.country.countryName || null : null,
  remote_org: remote && remote.organization ? remote.organization.org || remote.organization.asnOrg || null : null,
  file_hashes: hashes.slice(0, 5),
  event_count: Number(svc.count || 1),
  first_seen: svc.eventFirstSeen || f.createdAt || null,
  last_seen: svc.eventLastSeen || f.updatedAt || null,
  is_sample: !!((svc.additionalInfo || {}).sample) || /^\[SAMPLE\]/i.test(String(f.title || '')),
  console_url: 'https://' + region + '.console.aws.amazon.com/guardduty/home?region=' + region + '#/findings?macros=current&fId=' + f.id,
  received_via: inp.received_via,
  received_at: inp.received_at,
} }];
