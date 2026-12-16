// SOAR · AbuseIPDB result, normalised. Live answer when a key is set, otherwise a recorded sample.
const p = $('Plan enrichment').first().json;
const MOCK = {            // recorded-style answers for the documentation IP ranges used by the sample findings
  '198.51.100.0':  { score: 100, reports: 1432, country: 'RU', isp: 'Example Bulletproof Hosting', usage: 'Data Center/Web Hosting/Transit' },
  '198.51.100.23': { score: 87,  reports: 311,  country: 'CN', isp: 'Example Cloud', usage: 'Data Center/Web Hosting/Transit' },
  '203.0.113.50':  { score: 34,  reports: 9,    country: 'BR', isp: 'Example Telecom', usage: 'Fixed Line ISP' },
  '203.0.113.99':  { score: 0,   reports: 0,    country: 'GB', isp: 'Example Broadband', usage: 'Fixed Line ISP' },
};
let out;
if (p.abuse_mode === 'skip') out = { mode: 'skip', note: p.remote_ip ? 'private IP, not looked up' : 'no remote IP on this finding' };
else if (p.abuse_mode === 'mock') {
  const m = MOCK[p.remote_ip] || { score: 12, reports: 2, country: 'US', isp: 'Unknown', usage: 'Unknown' };
  out = { mode: 'mock', ip: p.remote_ip, abuse_score: m.score, total_reports: m.reports, country: m.country, isp: m.isp, usage_type: m.usage, note: '[MOCK] recorded sample, add ABUSEIPDB_API_KEY for live lookups' };
} else {
  const d = ($json && $json.data) || null;
  out = d ? { mode: 'live', ip: d.ipAddress, abuse_score: Number(d.abuseConfidenceScore || 0), total_reports: Number(d.totalReports || 0), country: d.countryCode || null, isp: d.isp || null, usage_type: d.usageType || null, note: '' }
          : { mode: 'error', ip: p.remote_ip, note: 'AbuseIPDB lookup failed: ' + String(($json && ($json.error && ($json.error.message || JSON.stringify($json.error)))) || 'no data').slice(0, 200) };
}
return [{ json: { abuseipdb: out } }];
