// SOAR · build the Slack message and the Jira ticket. They are always built (and kept in the audit
// record); they are only SENT when Slack / Jira are configured in .env.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $input.first().json;
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');   // nobody can plant Slack markup via an alert
const colour = { High: '#d32f2f', Medium: '#f9a825', Low: '#2e7d32' }[t.severity_label];
const n = t.triage_note;
const slack = { attachments: [{ color: colour, blocks: [
  { type: 'header', text: { type: 'plain_text', text: `${t.severity_label === 'High' ? '🚨' : t.severity_label === 'Medium' ? '⚠️' : 'ℹ️'} ${t.severity_label} · ${t.finding_type}`.slice(0, 150) } },
  { type: 'section', fields: [
    { type: 'mrkdwn', text: `*Incident*\n${esc(t.incident_id)}` },
    { type: 'mrkdwn', text: `*Severity*\n${t.severity} (${t.severity_label})` },
    { type: 'mrkdwn', text: `*Resource*\n${esc(t.resource)}` },
    { type: 'mrkdwn', text: `*Remote IP*\n${esc(t.remote_ip || 'none')}` },
    { type: 'mrkdwn', text: `*Playbook*\n${esc(t.playbook)}` },
    { type: 'mrkdwn', text: `*MITRE ATT&amp;CK*\n${esc(n.mitre_tactic)} / ${esc(n.mitre_technique)}` } ] },
  { type: 'section', text: { type: 'mrkdwn', text: `*What happened*\n${esc(n.summary)}\n*Threat intel (${esc(t.enrichment.verdict)})*\n${esc(t.enrichment.summary)}` } },
  { type: 'context', elements: [{ type: 'mrkdwn', text: `${esc(t.last_seen || t.received_at)} · seen ${t.event_count}x · <${t.console_url}|Open finding in GuardDuty>` }] },
] }] };

const para = text => ({ type: 'paragraph', content: [{ type: 'text', text: String(text) }] });
const jira = { fields: {
  project: { key: String(E('JIRA_PROJECT_KEY', 'SOAR')) },
  issuetype: { name: 'Task' },
  summary: `[${t.severity_label}] ${t.finding_type} on ${t.resource} (${t.incident_id})`.slice(0, 250),
  priority: { name: { High: 'High', Medium: 'Medium', Low: 'Low' }[t.severity_label] },
  labels: ['soar', 'guardduty', t.jira_label, 'severity-' + t.severity_label.toLowerCase()],
  description: { type: 'doc', version: 1, content: [
    para(`${t.title}`),
    para(`Incident ${t.incident_id} · finding ${t.finding_id} · severity ${t.severity} (${t.severity_label}) · account ${t.account_id} · ${t.region}`),
    para(`Resource: ${t.resource}. Remote IP: ${t.remote_ip || 'none'}. Seen ${t.event_count} time(s), last ${t.last_seen || 'unknown'}.`),
    para(`Summary: ${n.summary}`),
    para(`MITRE ATT&CK: ${n.mitre_tactic} / ${n.mitre_technique}. False positive likelihood: ${n.false_positive_likelihood}%.`),
    para(`Threat intel (${t.enrichment.verdict}): ${t.enrichment.summary}`),
    para(`Playbook: ${t.playbook}. ${t.playbook_steps}`),
    para(`GuardDuty: ${t.console_url}`),
  ] },
} };
const jiraBase = String(E('JIRA_BASE_URL', '')).replace(/\/+$/, '');
return [{ json: Object.assign({}, t, {
  slack_mode: E('SLACK_WEBHOOK_URL', '') ? 'live' : 'logged',
  jira_mode: jiraBase ? 'live' : 'logged',
  jira_url: jiraBase ? jiraBase + '/rest/api/3/issue' : '',
  slack_payload: slack, jira_payload: jira,
}) }];
