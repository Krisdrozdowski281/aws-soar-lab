// SOAR · a failed run must never be silent: one line to the error log, and Slack if configured.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const e = $input.first().json || {};
const x = e.execution || {}, w = e.workflow || {};
const rec = { at: new Date().toISOString(), workflow: w.name || null, execution_id: x.id || null, node: x.lastNodeExecuted || null,
  message: String((x.error && x.error.message) || (e.trigger && e.trigger.error && e.trigger.error.message) || 'unknown error').slice(0, 500) };
return [{ json: { line: JSON.stringify(rec) + '\n', slack_live: !!E('SLACK_WEBHOOK_URL', ''),
  slack_payload: { text: `:x: SOAR workflow failed at *${String(rec.node || '?').replace(/[<>&]/g, '')}*: ${rec.message.replace(/[<>&]/g, '')} (execution ${rec.execution_id})` } } }];
