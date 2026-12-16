// SOAR · record what actually happened with Slack and Jira.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $('Build Slack and Jira').first().json;
const ran = name => { try { return $(name).isExecuted ? $(name).first().json : null; } catch (e) { return null; } };
const s = ran('Slack: post alert'), j = ran('Jira: create ticket');
const slack = t.slack_mode === 'logged' ? { status: 'logged_only', note: 'SLACK_WEBHOOK_URL not set' }
  : s && !s.error ? { status: 'sent' } : { status: 'failed', note: String((s && s.error && (s.error.message || JSON.stringify(s.error))) || 'no response').slice(0, 200) };
const base = String(E('JIRA_BASE_URL', '')).replace(/\/+$/, '');
const jira = t.jira_mode === 'logged' ? { status: 'logged_only', note: 'JIRA_BASE_URL not set' }
  : j && j.key ? { status: 'created', key: j.key, url: base + '/browse/' + j.key } : { status: 'failed', note: String((j && j.error && (j.error.message || JSON.stringify(j.error))) || 'no response').slice(0, 200) };
return [{ json: Object.assign({}, t, { notifications: { slack, jira } }) }];
