// SOAR · dedupe: GuardDuty re-sends a finding every time it updates. Process it once per window,
// count the repeats, and stop an alert flood from opening 200 tickets.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $input.first().json;
const windowMs = Math.max(1, Number(E('SOAR_DEDUPE_MINUTES', 15))) * 60000;
const store = $getWorkflowStaticData('global');
store.seen = store.seen || {};
const now = Date.now();
for (const k of Object.keys(store.seen)) if (now - store.seen[k].first > windowMs) delete store.seen[k];
const hit = store.seen[t.finding_id];
let duplicate = false, repeat_count = 1;
if (hit) { hit.count += 1; duplicate = true; repeat_count = hit.count; }
else store.seen[t.finding_id] = { first: now, count: 1, incident_id: t.incident_id };
return [{ json: Object.assign({}, t, { duplicate, repeat_count, dedupe_window_minutes: windowMs / 60000 }) }];
