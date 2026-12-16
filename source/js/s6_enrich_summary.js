// SOAR · put the two lookups back onto the incident and give one plain verdict.
const p = $('Plan enrichment').first().json;
const m = $input.first().json || {};
const a = m.abuseipdb || { mode: 'error', note: 'missing' };
const v = m.virustotal || { mode: 'error', note: 'missing' };
const has = x => x.mode === 'live' || x.mode === 'mock';
let verdict = 'unknown';
if (has(a) || has(v)) {
  const bad = (has(a) && a.abuse_score >= 75) || (has(v) && v.malicious >= 5);
  const sus = (has(a) && a.abuse_score >= 25) || (has(v) && (v.malicious >= 1 || v.suspicious >= 3));
  verdict = bad ? 'malicious' : sus ? 'suspicious' : 'clean';
}
const parts = [];
if (has(a)) parts.push(`AbuseIPDB: ${a.ip} scores ${a.abuse_score}/100 from ${a.total_reports} reports (${a.country || '??'}, ${a.isp || 'unknown ISP'})`);
else parts.push('AbuseIPDB: ' + a.note);
if (has(v)) parts.push(`VirusTotal: ${v.kind} ${v.indicator.length > 20 ? v.indicator.slice(0, 16) + '...' : v.indicator} flagged by ${v.malicious} engines` + (v.name ? ` (${v.name})` : ''));
else parts.push('VirusTotal: ' + v.note);
const mock = a.mode === 'mock' || v.mode === 'mock';
return [{ json: Object.assign({}, p, { enrichment: { verdict, summary: (mock ? '[MOCK] ' : '') + parts.join(' | '), abuseipdb: a, virustotal: v } }) }];
