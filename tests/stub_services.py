"""Local stand-ins for Slack, AbuseIPDB and VirusTotal, so the LIVE branches of the workflow can be
tested without real accounts. Listens on 127.0.0.1:5699 and logs what it received to data\\stub-requests.jsonl.

    python tests\\stub_services.py
"""
import json
import pathlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

LOG = pathlib.Path(__file__).parent.parent / "data" / "stub-requests.jsonl"


class H(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _log(self, body=None):
        rec = {"method": self.command, "path": self.path, "has_key_header": bool(self.headers.get("Key") or self.headers.get("x-apikey")), "body": body}
        with LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")

    def do_GET(self):
        u = urlparse(self.path)
        self._log()
        if u.path == "/api/v2/check":
            ip = parse_qs(u.query).get("ipAddress", ["?"])[0]
            self._send(200, {"data": {"ipAddress": ip, "abuseConfidenceScore": 91, "totalReports": 204, "countryCode": "NL", "isp": "Stub Hosting BV", "usageType": "Data Center/Web Hosting/Transit"}})
        elif u.path.startswith("/api/v3/"):
            self._send(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 1, "harmless": 55, "undetected": 20}, "meaningful_name": "stub-indicator"}}})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")
        try:
            body = json.loads(body)
        except ValueError:
            pass
        self._log(body)
        self._send(200, {"ok": True})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print("stub services on http://127.0.0.1:5699")
    HTTPServer(("127.0.0.1", 5699), H).serve_forever()
