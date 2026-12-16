// SOAR · VirusTotal result, normalised. Live answer when a key is set, otherwise a recorded sample.
const p = $('Plan enrichment').first().json;
const MOCK = {
  '198.51.100.0':  { malicious: 14, suspicious: 2, harmless: 60 },
  '198.51.100.23': { malicious: 6,  suspicious: 1, harmless: 70 },
  '203.0.113.50':  { malicious: 1,  suspicious: 0, harmless: 82 },
  '203.0.113.99':  { malicious: 0,  suspicious: 0, harmless: 88 },
  // EICAR test file (harmless, flagged by every engine on purpose)
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f': { malicious: 62, suspicious: 0, harmless: 0, name: 'eicar.com' },
};
let out;
if (p.vt_mode === 'skip') out = { mode: 'skip', note: 'no public IP or file hash on this finding' };
else if (p.vt_mode === 'mock') {
  const m = MOCK[p.vt_target.value] || { malicious: 0, suspicious: 0, harmless: 75 };
  out = { mode: 'mock', kind: p.vt_target.kind, indicator: p.vt_target.value, malicious: m.malicious, suspicious: m.suspicious, harmless: m.harmless, name: m.name || null, note: '[MOCK] recorded sample, add VIRUSTOTAL_API_KEY for live lookups' };
} else {
  const a = $json && $json.data && $json.data.attributes;
  const s = a && a.last_analysis_stats;
  out = s ? { mode: 'live', kind: p.vt_target.kind, indicator: p.vt_target.value, malicious: Number(s.malicious || 0), suspicious: Number(s.suspicious || 0), harmless: Number(s.harmless || 0) + Number(s.undetected || 0), name: a.meaningful_name || null, note: '' }
          : { mode: 'error', kind: p.vt_target.kind, indicator: p.vt_target.value, note: 'VirusTotal lookup failed or indicator unknown: ' + String(($json && $json.error && ($json.error.message || JSON.stringify($json.error))) || 'no data').slice(0, 200) };
}
return [{ json: { virustotal: out } }];
