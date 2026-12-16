// SOAR · read the triage note from the gateway. Any failure falls back to the rule-based note.
const t = $('Enrichment summary').first().json;
const req = $('Build triage request').first().json;
const r = $input.first().json || {};
const g = r._gateway || {};
let note = null, source = 'rules';
if (g.ok && g.mode !== 'skip') {
  try {
    const o = JSON.parse(((r.content || [])[0] || {}).text || '');
    if (o && typeof o.summary === 'string' && typeof o.mitre_technique === 'string') {
      note = { mitre_tactic: String(o.mitre_tactic).slice(0, 80), mitre_technique: String(o.mitre_technique).slice(0, 120),
        false_positive_likelihood: Math.max(0, Math.min(100, Math.round(Number(o.false_positive_likelihood) || 0))),
        summary: String(o.summary).slice(0, 600), recommended_action: String(o.recommended_action || '').slice(0, 300) };
      source = g.mode === 'live' ? 'claude' : 'mock';
    }
  } catch (e) { /* fall through */ }
}
if (!note) note = req.fallback;
return [{ json: Object.assign({}, t, { triage_note: Object.assign({ source, model: source === 'claude' ? g.model : null, cost_usd: Number(g.cost_usd || 0), gateway_error: g.error || null }, note) }) }];
