// SOAR · check the shared secret, then unwrap the alert to a plain GuardDuty finding.
// Accepts: an EventBridge event (source aws.guardduty), an SNS/SQS wrapper around one, or a bare finding.
const E = (k, d) => { try { const v = $env[k]; return (v === undefined || v === '') ? d : v; } catch (e) { return d; } };
const req = $input.first().json || {};
const headers = req.headers || {};
const secret = String(E('SOAR_WEBHOOK_SECRET', ''));
const given = String(headers['x-soar-secret'] || '');
const reject = (status, reason) => [{ json: { ok: false, status, reason } }];

if (!secret) return reject(503, 'SOAR_WEBHOOK_SECRET is not set in .env');
// Constant-time compare so the secret cannot be guessed one character at a time.
let diff = secret.length ^ given.length;
for (let i = 0; i < secret.length; i++) diff |= secret.charCodeAt(i) ^ (given.charCodeAt(i) || 0);
if (diff !== 0) return reject(401, 'bad or missing X-Soar-Secret header');

const parse = v => { if (typeof v !== 'string') return v; try { return JSON.parse(v); } catch (e) { return null; } };
let b = parse(req.body);
let via = 'direct';
if (b && typeof b.Body === 'string') { b = parse(b.Body); via = 'sqs'; }          // SQS message
if (b && typeof b.Message === 'string') { b = parse(b.Message); via = 'sns'; }    // SNS envelope
let finding = null;
if (b && b.source === 'aws.guardduty' && b['detail-type'] === 'GuardDuty Finding' && b.detail) {
  finding = b.detail; if (via === 'direct') via = 'eventbridge';
} else if (b && b.schemaVersion && b.id && b.type && b.severity !== undefined) {
  finding = b;
}
if (headers['x-soar-via']) via = String(headers['x-soar-via']).slice(0, 20);
if (!finding) return reject(400, 'not a GuardDuty finding (expected an EventBridge event with source aws.guardduty)');

const sev = Number(finding.severity);
if (typeof finding.type !== 'string' || !/^[A-Za-z]+:[A-Za-z0-9]+\/.+/.test(finding.type)) return reject(400, 'finding.type is not a GuardDuty finding type');
if (typeof finding.id !== 'string' || !/^[A-Za-z0-9-]{8,64}$/.test(finding.id)) return reject(400, 'finding.id is missing or malformed');
if (!(sev >= 0 && sev <= 10)) return reject(400, 'finding.severity must be 0 to 10');

return [{ json: { ok: true, status: 200, received_via: via, received_at: new Date().toISOString(), finding } }];
