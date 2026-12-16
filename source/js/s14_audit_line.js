// SOAR · one JSON line for the local audit log (data/audit-log.jsonl), plus the answer sent back to the caller.
const a = $('Build audit record').first().json;
const record = Object.assign({}, a.record);
let ddb = { status: a.audit_live ? 'failed' : 'dry_run' };
try { if (a.audit_live && $('DynamoDB: put audit item').isExecuted) { const r = $('DynamoDB: put audit item').first().json || {}; ddb = r.error ? { status: 'failed', note: String(r.error.message || JSON.stringify(r.error)).slice(0, 200) } : { status: 'written', table: a.ddb.TableName }; } } catch (e) { /* keep failed */ }
record.audit = { dynamodb: ddb, local_log: 'data/audit-log.jsonl' };
record.actions = record.actions.concat(['audit:' + ddb.status]);
const reply = Object.assign({ status: 'processed' }, record); delete reply.slack_message; delete reply.jira_ticket;
return [{ json: { line: JSON.stringify(record) + '\n', reply } }];
