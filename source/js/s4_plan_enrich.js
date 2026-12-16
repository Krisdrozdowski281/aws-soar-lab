// SOAR · decide what to look up and whether the lookups are live or recorded samples.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const t = $input.first().json;
const hasAbuse = !!E('ABUSEIPDB_API_KEY', ''), hasVt = !!E('VIRUSTOTAL_API_KEY', '');
const publicIp = t.remote_ip && !t.remote_ip_private ? t.remote_ip : null;
const hash = (t.file_hashes[0] || {}).hash || null;
// VirusTotal: a file hash is the stronger indicator, so prefer it over the IP.
const vt_target = hash ? { kind: 'file', value: hash } : publicIp ? { kind: 'ip', value: publicIp } : null;
return [{ json: Object.assign({}, t, {
  abuse_mode: !publicIp ? 'skip' : hasAbuse ? 'live' : 'mock',
  vt_mode: !vt_target ? 'skip' : hasVt ? 'live' : 'mock',
  vt_target,
  vt_url: vt_target ? E('VIRUSTOTAL_BASE_URL', 'https://www.virustotal.com') + '/api/v3/' + (vt_target.kind === 'file' ? 'files/' : 'ip_addresses/') + vt_target.value : '',
}) }];
