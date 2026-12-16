// SOAR · containment result (live Lambda answer, or the dry-run record).
const t = $('Decide containment').first().json;
const c = Object.assign({}, t.containment);
let live = null; try { live = $('Lambda: quarantine and snapshot').isExecuted ? $('Lambda: quarantine and snapshot').first().json : null; } catch (e) { live = null; }
if (c.decision !== 'contain') c.status = c.decision === 'refused' ? 'refused' : 'not_required';
else if (c.mode === 'dryrun') c.status = 'dry_run';
else if (live && live.ok === true) { c.status = 'contained'; c.quarantine_sg = live.quarantine_sg || null; c.original_sgs = live.original_sgs || []; c.snapshots = live.snapshots || []; }
else { c.status = 'failed'; c.error = String((live && (live.error && (live.error.message || live.error) || live.errorMessage)) || 'no answer from Lambda').slice(0, 300); }
const out = Object.assign({}, t, { containment: c });
delete out.lambda_payload; delete out.lambda_url; delete out.contain_live;
return [{ json: out }];
