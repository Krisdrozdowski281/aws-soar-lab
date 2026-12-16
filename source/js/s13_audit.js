// SOAR · audit record: one item per incident with every decision and action, for DynamoDB and the local log.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $input.first().json;
const c = t.containment, nf = t.notifications;
const actions = [
  'triaged:' + t.severity_label, 'routed:' + t.playbook_key,
  'enriched:' + t.enrichment.verdict, 'triage_note:' + t.triage_note.source,
  'slack:' + nf.slack.status, 'jira:' + nf.jira.status + (nf.jira.key ? ':' + nf.jira.key : ''),
  'containment:' + c.status,
];
const record = {
  incident_id: t.incident_id, finding_id: t.finding_id, finding_type: t.finding_type,
  severity: t.severity, severity_label: t.severity_label, title: t.title,
  account_id: t.account_id, region: t.region, resource: t.resource, instance_id: t.instance_id, remote_ip: t.remote_ip,
  is_sample: t.is_sample, event_count: t.event_count, first_seen: t.first_seen, last_seen: t.last_seen,
  received_via: t.received_via, received_at: t.received_at, completed_at: new Date().toISOString(),
  playbook: t.playbook, playbook_steps: t.playbook_steps,
  enrichment: t.enrichment, triage_note: t.triage_note, notifications: nf, containment: c,
  actions, aws_mode: c.mode, console_url: t.console_url,
  slack_message: t.slack_payload, jira_ticket: t.jira_payload,
};
const S = v => ({ S: String(v ?? '') });
const ddb = { TableName: String(E('SOAR_DDB_TABLE', 'soar-lab-incidents')), Item: {
  incident_id: S(record.incident_id), finding_id: S(record.finding_id), finding_type: S(record.finding_type),
  severity: { N: String(record.severity) }, severity_label: S(record.severity_label), resource: S(record.resource),
  remote_ip: S(record.remote_ip), playbook: S(record.playbook), actions: { L: actions.map(S) },
  enrichment_summary: S(record.enrichment.summary), enrichment_verdict: S(record.enrichment.verdict),
  mitre: S(record.triage_note.mitre_tactic + ' / ' + record.triage_note.mitre_technique),
  containment_status: S(c.status), containment_detail: S(JSON.stringify(c).slice(0, 3000)),
  jira_key: S(nf.jira.key), received_at: S(record.received_at), completed_at: S(record.completed_at),
  // auto-expire lab records after 90 days (DynamoDB TTL)
  expires_at: { N: String(Math.floor(Date.now() / 1000) + 90 * 86400) },
} };
return [{ json: { record, ddb, ddb_url: `https://dynamodb.${t.region}.amazonaws.com/`, audit_live: c.mode === 'live' } }];
