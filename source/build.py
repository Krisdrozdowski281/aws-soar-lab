"""Builds the n8n workflow JSON files in ..\\workflows from the JavaScript in .\\js.

    python build.py

Only needed after changing the code in js\\. Normal setup just imports ..\\workflows.
"""
import json
import pathlib
import uuid

HERE = pathlib.Path(__file__).parent
OUT = HERE.parent / "workflows"
FILES = "/home/node/.n8n-files"
NS = uuid.UUID("5f0a6c1e-0000-4000-8000-50a12ab00001")

MAIN_ID, SQS_ID, ERR_ID, GATEWAY_ID = "SoarMain00000001", "SoarSqsIntake002", "SoarErrors000009", "DrozzGateway0001"


def js(name):
    return (HERE / "js" / name).read_text(encoding="utf-8")


class Flow:
    def __init__(self, wid, name, settings=None):
        self.wid, self.name, self.nodes, self.conns = wid, name, [], {}
        self.settings = {"executionOrder": "v1", "timezone": "Europe/London"}
        self.settings.update(settings or {})

    def node(self, name, typ, ver, params, pos, **extra):
        n = {"parameters": params, "id": str(uuid.uuid5(NS, self.wid + name)), "name": name,
             "type": "n8n-nodes-base." + typ, "typeVersion": ver, "position": list(pos)}
        n.update({k: v for k, v in extra.items() if v is not None})
        self.nodes.append(n)
        return name

    def code(self, name, file, pos, **extra):
        return self.node(name, "code", 2, {"jsCode": js(file)}, pos, **extra)

    def note(self, text, pos, w=420, h=220, color=None):
        p = {"content": text, "height": h, "width": w}
        if color:
            p["color"] = color
        self.node("Note " + str(len(self.nodes)), "stickyNote", 1, p, pos)

    def link(self, a, b, out=0, inp=0):
        outs = self.conns.setdefault(a, {"main": []})["main"]
        while len(outs) <= out:
            outs.append([])
        outs[out].append({"node": b, "type": "main", "index": inp})

    def chain(self, *names):
        for a, b in zip(names, names[1:]):
            self.link(a, b)

    def dump(self, filename):
        wf = {"name": self.name, "nodes": self.nodes, "connections": self.conns, "active": False,
              "settings": self.settings, "pinData": {}, "meta": {"templateCredsSetupCompleted": False}, "id": self.wid}
        (OUT / filename).write_text(json.dumps(wf, indent=2, ensure_ascii=False), encoding="utf-8")
        print("wrote", filename, len(self.nodes), "nodes")


def if_equals(left, right):
    return {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose"},
                           "conditions": [{"id": str(uuid.uuid5(NS, left + right)), "leftValue": left, "rightValue": right,
                                           "operator": {"type": "string", "operation": "equals"}}],
                           "combinator": "and"}, "options": {}}


def switch_rule(values, key):
    return {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose", "version": 2},
                           "conditions": [{"id": str(uuid.uuid5(NS, key + v)), "leftValue": "={{ $json.threat_purpose }}",
                                           "rightValue": v, "operator": {"type": "string", "operation": "equals"}} for v in values],
                           "combinator": "or"},
            "renameOutput": True, "outputKey": key}


def playbook(key, title, steps, label, contain):
    def a(name, value, typ="string"):
        return {"id": str(uuid.uuid5(NS, key + name)), "name": name, "value": value, "type": typ}
    return {"mode": "manual", "includeOtherFields": True, "options": {},
            "assignments": {"assignments": [a("playbook_key", key), a("playbook", title), a("playbook_steps", steps),
                                            a("jira_label", label), a("containment_allowed", contain, "boolean")]}}


HTTP_RETRY = dict(onError="continueRegularOutput", retryOnFail=True, maxTries=3, waitBetweenTries=3000)
AWS_CRED = None  # picked in the n8n editor in Stage B (an empty credential id blocks publishing)


def aws_json_call(url_expr, target, body_expr):
    """Signed AWS JSON-protocol call through the HTTP Request node and n8n's AWS credential (SigV4)."""
    return {"method": "POST", "url": url_expr, "authentication": "predefinedCredentialType", "nodeCredentialType": "aws",
            "sendHeaders": True, "headerParameters": {"parameters": [{"name": "X-Amz-Target", "value": target}]},
            "sendBody": True, "contentType": "raw", "rawContentType": "application/x-amz-json-1.0", "body": body_expr,
            "options": {"timeout": 30000}}


# --------------------------------------------------------------------------------------------
# 1 · main incident response workflow
# --------------------------------------------------------------------------------------------
def build_main():
    f = Flow(MAIN_ID, "SOAR 1 · GuardDuty incident response", {"errorWorkflow": ERR_ID, "callerPolicy": "workflowsFromSameOwner"})
    y = 0
    f.note("## SOAR 1 · GuardDuty incident response\n"
           "**In:** a GuardDuty finding (EventBridge event) posted to `/webhook/soar-guardduty` with the `X-Soar-Secret` header. "
           "In Stage B the SQS intake workflow posts here too, so there is one pipeline with two doors.\n\n"
           "**Flow:** verify → triage → dedupe → enrich (AbuseIPDB + VirusTotal in parallel) → Claude triage note → "
           "route by finding type → Slack + Jira → contain (High + Backdoor/Trojan + lab instance only) → audit.\n\n"
           "**Modes (.env):** `SOAR_AWS_MODE=dryrun` logs the AWS calls and changes nothing. Empty Slack/Jira/enrichment keys mean "
           "that step is built and logged, not sent.", (-80, -420), 620, 300)
    f.note("### 1 · Intake\nSecret check (constant time), unwrap EventBridge / SQS / SNS, validate it really is a GuardDuty finding. "
           "Anything else gets a 4xx and stops here.", (-80, 180), 620, 130, 7)
    f.node("Alert webhook", "webhook", 2, {"httpMethod": "POST", "path": "soar-guardduty", "responseMode": "responseNode", "options": {}},
           (0, y), webhookId=str(uuid.uuid5(NS, "soar-guardduty-hook")))
    f.code("Verify and unwrap", "s1_unwrap.js", (220, y))
    f.node("Valid finding?", "if", 2, if_equals("={{ String($json.ok) }}", "true"), (440, y))
    f.node("Reject", "respondToWebhook", 1.1, {"respondWith": "json",
           "responseBody": "={{ JSON.stringify({ status: 'rejected', reason: $json.reason }) }}",
           "options": {"responseCode": "={{ $json.status }}"}}, (660, 220))
    f.code("Triage: extract fields", "s2_triage.js", (660, y))
    f.code("Dedupe", "s3_dedupe.js", (880, y))
    f.node("New incident?", "if", 2, if_equals("={{ String($json.duplicate) }}", "false"), (1100, y))
    f.node("Duplicate", "respondToWebhook", 1.1, {"respondWith": "json",
           "responseBody": "={{ JSON.stringify({ status: 'duplicate', incident_id: $json.incident_id, finding_id: $json.finding_id, repeat_count: $json.repeat_count, note: 'already handled inside the dedupe window, counted only' }) }}",
           "options": {"responseCode": 200}}, (1320, 220))
    f.chain("Alert webhook", "Verify and unwrap", "Valid finding?")
    f.link("Valid finding?", "Triage: extract fields", 0)
    f.link("Valid finding?", "Reject", 1)
    f.chain("Triage: extract fields", "Dedupe", "New incident?")
    f.link("New incident?", "Duplicate", 1)

    # enrichment, two lookups in parallel then merged
    f.note("### 2 · Enrichment (parallel)\nAbuseIPDB scores the remote IP, VirusTotal checks the file hash (or the IP). "
           "No key in `.env` → a recorded sample answer marked `[MOCK]`. A failed lookup never stops the incident.", (1300, -420), 900, 110, 4)
    f.code("Plan enrichment", "s4_plan_enrich.js", (1320, y))
    f.link("New incident?", "Plan enrichment", 0)
    f.node("AbuseIPDB live?", "if", 2, if_equals("={{ $json.abuse_mode }}", "live"), (1540, -160))
    f.node("AbuseIPDB: check IP", "httpRequest", 4.2, {
        "url": "={{ ($env.ABUSEIPDB_BASE_URL || 'https://api.abuseipdb.com') + '/api/v2/check' }}", "sendQuery": True,
        "queryParameters": {"parameters": [{"name": "ipAddress", "value": "={{ $json.remote_ip }}"}, {"name": "maxAgeInDays", "value": "90"}]},
        "sendHeaders": True, "headerParameters": {"parameters": [{"name": "Key", "value": "={{ $env.ABUSEIPDB_API_KEY }}"}, {"name": "Accept", "value": "application/json"}]},
        "options": {"timeout": 15000}}, (1760, -260), **HTTP_RETRY)
    f.code("AbuseIPDB verdict", "s5_abuse.js", (1980, -160))
    f.node("VirusTotal live?", "if", 2, if_equals("={{ $json.vt_mode }}", "live"), (1540, 120))
    f.node("VirusTotal: look up", "httpRequest", 4.2, {
        "url": "={{ $json.vt_url }}", "sendHeaders": True,
        "headerParameters": {"parameters": [{"name": "x-apikey", "value": "={{ $env.VIRUSTOTAL_API_KEY }}"}, {"name": "Accept", "value": "application/json"}]},
        "options": {"timeout": 15000}}, (1760, 20), **HTTP_RETRY)
    f.code("VirusTotal verdict", "s5_vt.js", (1980, 120))
    f.node("Merge lookups", "merge", 3, {"mode": "combine", "combineBy": "combineByPosition", "options": {}}, (2200, y))
    f.code("Enrichment summary", "s6_enrich_summary.js", (2420, y))
    for src in ("AbuseIPDB live?", "VirusTotal live?"):
        f.link("Plan enrichment", src)
    f.link("AbuseIPDB live?", "AbuseIPDB: check IP", 0)
    f.link("AbuseIPDB live?", "AbuseIPDB verdict", 1)
    f.link("AbuseIPDB: check IP", "AbuseIPDB verdict")
    f.link("VirusTotal live?", "VirusTotal: look up", 0)
    f.link("VirusTotal live?", "VirusTotal verdict", 1)
    f.link("VirusTotal: look up", "VirusTotal verdict")
    f.link("AbuseIPDB verdict", "Merge lookups", 0, 0)
    f.link("VirusTotal verdict", "Merge lookups", 0, 1)
    f.link("Merge lookups", "Enrichment summary")

    # Claude triage note (advisory only)
    f.note("### 3 · Triage note (advisory)\nClaude adds a summary and a MITRE ATT&CK mapping through the Claude Gateway "
           "(strict JSON, budget guard, mock until the API key exists). It never decides severity, routing or containment.", (2400, -420), 660, 110, 5)
    f.code("Build triage request", "s7_ai_request.js", (2640, y))
    f.node("Claude Gateway", "executeWorkflow", 1.2, {
        "source": "database", "workflowId": {"__rl": True, "value": GATEWAY_ID, "mode": "id"},
        "workflowInputs": {"mappingMode": "defineBelow", "value": {}, "matchingColumns": [], "schema": [],
                           "attemptToConvertTypes": False, "convertFieldsToString": True},
        "mode": "each", "options": {"waitForSubWorkflow": True}}, (2860, y), onError="continueRegularOutput")
    f.code("Read triage note", "s7_ai_read.js", (3080, y))
    f.chain("Enrichment summary", "Build triage request", "Claude Gateway", "Read triage note")

    # route by finding type
    f.note("### 4 · Route by finding type\nOne playbook per GuardDuty threat purpose. Only the Backdoor / Trojan playbook is allowed to isolate.",
           (3280, -620), 660, 100, 3)
    f.node("Route by finding type", "switch", 3.2, {"rules": {"values": [
        switch_rule(["UnauthorizedAccess"], "UnauthorizedAccess"),
        switch_rule(["Backdoor", "Trojan"], "Backdoor / Trojan"),
        switch_rule(["Exfiltration"], "Exfiltration"),
        switch_rule(["CredentialAccess", "Recon"], "CredentialAccess / Recon"),
    ]}, "options": {"fallbackOutput": "extra"}}, (3300, y))
    f.link("Read triage note", "Route by finding type")
    books = [
        ("unauthorized_access", "Unauthorized access", "Confirm whether the login or API activity was expected. If not: rotate the affected credentials, review CloudTrail for what the identity did, and tighten the security group or IAM policy that allowed it.", "unauthorized-access", False),
        ("malware_backdoor", "Malware / backdoor", "Isolate the instance in the quarantine security group, snapshot its volumes for forensics, then investigate from the snapshot. Do not terminate until evidence is preserved.", "malware-backdoor", True),
        ("exfiltration", "Data exfiltration", "Identify the data and the identity involved, revoke its active sessions, block public access on the bucket, and assess what left the account.", "exfiltration", False),
        ("credential_recon", "Credential access / recon", "Check whether the probing reached anything open. Close unneeded ports, enforce MFA, and watch for a follow-up finding from the same source.", "credential-recon", False),
        ("default", "General triage", "No dedicated playbook for this finding type. Review manually and add a playbook if it recurs.", "general", False),
    ]
    for i, (key, title, steps, label, contain) in enumerate(books):
        name = "Playbook: " + title
        f.node(name, "set", 3.4, playbook(key, title, steps, label, contain), (3540, -480 + i * 180))
        f.link("Route by finding type", name, i)
        f.link(name, "Build Slack and Jira")

    # notify
    f.note("### 5 · Slack and Jira\nMessage and ticket are always built and kept in the audit record. They are sent only when "
           "`SLACK_WEBHOOK_URL` / `JIRA_BASE_URL` are set (Jira uses the n8n credential, never a token in the workflow).", (3760, -420), 1060, 110, 6)
    f.code("Build Slack and Jira", "s9_notify.js", (3780, y))
    f.node("Slack configured?", "if", 2, if_equals("={{ $json.slack_mode }}", "live"), (4000, y))
    f.node("Slack: post alert", "httpRequest", 4.2, {
        "method": "POST", "url": "={{ $env.SLACK_WEBHOOK_URL }}", "sendBody": True, "specifyBody": "json",
        "jsonBody": "={{ JSON.stringify($json.slack_payload) }}", "options": {"timeout": 15000}}, (4220, -120), **HTTP_RETRY)
    f.node("Jira configured?", "if", 2, if_equals("={{ $('Build Slack and Jira').first().json.jira_mode }}", "live"), (4440, y))
    f.node("Jira: create ticket", "httpRequest", 4.2, {
        "method": "POST", "url": "={{ $('Build Slack and Jira').first().json.jira_url }}",
        "authentication": "predefinedCredentialType", "nodeCredentialType": "jiraSoftwareCloudApi",
        "sendBody": True, "specifyBody": "json", "jsonBody": "={{ JSON.stringify($('Build Slack and Jira').first().json.jira_payload) }}",
        "options": {"timeout": 20000}}, (4660, -120), **HTTP_RETRY)
    f.code("Notification results", "s10_collect.js", (4880, y))
    f.chain("Build Slack and Jira", "Slack configured?")
    f.link("Slack configured?", "Slack: post alert", 0)
    f.link("Slack configured?", "Jira configured?", 1)
    f.link("Slack: post alert", "Jira configured?")
    f.link("Jira configured?", "Jira: create ticket", 0)
    f.link("Jira configured?", "Notification results", 1)
    f.link("Jira: create ticket", "Notification results")

    # contain
    f.note("### 6 · Containment (High + Backdoor/Trojan + lab instance only)\nOne small Lambda swaps the instance into the empty "
           "quarantine security group, tags it, and snapshots its volumes. n8n itself holds no EC2 permissions. "
           "`dryrun` records the exact calls instead.", (5080, -420), 860, 110, 1)
    f.code("Decide containment", "s11_contain_plan.js", (5100, y))
    f.node("Contain live?", "if", 2, if_equals("={{ String($json.contain_live) }}", "true"), (5320, y))
    f.node("Lambda: quarantine and snapshot", "httpRequest", 4.2, {
        "method": "POST", "url": "={{ $json.lambda_url }}", "authentication": "predefinedCredentialType", "nodeCredentialType": "aws",
        "sendBody": True, "specifyBody": "json", "jsonBody": "={{ JSON.stringify($json.lambda_payload) }}",
        "options": {"timeout": 60000}}, (5540, -120), credentials=AWS_CRED, onError="continueRegularOutput")
    f.code("Containment result", "s12_contain_result.js", (5760, y))
    f.chain("Notification results", "Decide containment", "Contain live?")
    f.link("Contain live?", "Lambda: quarantine and snapshot", 0)
    f.link("Contain live?", "Containment result", 1)
    f.link("Lambda: quarantine and snapshot", "Containment result")

    # audit
    f.note("### 7 · Audit trail\nOne record per incident: every decision and action. DynamoDB in live mode, and always one line in "
           "`data/audit-log.jsonl`. The same record is the answer to the caller.", (5960, -420), 1300, 110, 2)
    f.code("Build audit record", "s13_audit.js", (5980, y))
    f.node("Audit live?", "if", 2, if_equals("={{ String($json.audit_live) }}", "true"), (6200, y))
    f.node("DynamoDB: put audit item", "httpRequest", 4.2,
           aws_json_call("={{ $json.ddb_url }}", "DynamoDB_20120810.PutItem", "={{ JSON.stringify($json.ddb) }}"),
           (6420, -120), credentials=AWS_CRED, **HTTP_RETRY)
    f.code("Audit line", "s14_audit_line.js", (6640, y))
    f.node("Line to file", "convertToFile", 1.1, {"operation": "toText", "sourceProperty": "line", "options": {"fileName": "audit-line.txt"}}, (6860, y))
    f.node("Append audit log", "readWriteFile", 1, {"operation": "write", "fileName": FILES + "/audit-log.jsonl", "options": {"append": True}}, (7080, y))
    f.node("Respond: incident record", "respondToWebhook", 1.1, {"respondWith": "json",
           "responseBody": "={{ JSON.stringify($('Audit line').first().json.reply) }}", "options": {"responseCode": 200}}, (7300, y))
    f.chain("Containment result", "Build audit record", "Audit live?")
    f.link("Audit live?", "DynamoDB: put audit item", 0)
    f.link("Audit live?", "Audit line", 1)
    f.link("DynamoDB: put audit item", "Audit line")
    f.chain("Audit line", "Line to file", "Append audit log", "Respond: incident record")
    f.dump("01-soar-guardduty-incident-response.json")


# --------------------------------------------------------------------------------------------
# 2 · SQS intake (Stage B): pull findings from the queue, hand them to workflow 1
# --------------------------------------------------------------------------------------------
def build_sqs():
    f = Flow(SQS_ID, "SOAR 2 · SQS intake (Stage B)", {"errorWorkflow": ERR_ID})
    f.note("## SOAR 2 · SQS intake (Stage B, leave unpublished in Stage A)\n"
           "EventBridge puts every GuardDuty finding on an SQS queue. This workflow collects them once a minute and posts each one to "
           "workflow 1. **Nothing on this PC is reachable from the internet:** n8n only makes outbound calls.\n\n"
           "A message is deleted only after workflow 1 answers `processed` or `duplicate`. Anything else stays on the queue and, after "
           "3 tries, moves to the dead-letter queue.\n\nNeeds: the `AWS SOAR lab` credential and `SOAR_SQS_QUEUE_URL` in `.env`.", (-80, -380), 640, 290)
    sqs = "={{ 'https://sqs.' + ($env.SOAR_AWS_REGION || 'eu-west-2') + '.amazonaws.com/' }}"
    f.node("Every minute", "scheduleTrigger", 1.2, {"rule": {"interval": [{"field": "minutes", "minutesInterval": 1}]}}, (0, 0))
    f.node("SQS: receive", "httpRequest", 4.2, aws_json_call(sqs, "AmazonSQS.ReceiveMessage",
           "={{ JSON.stringify({ QueueUrl: $env.SOAR_SQS_QUEUE_URL, MaxNumberOfMessages: 10, WaitTimeSeconds: 10, VisibilityTimeout: 120 }) }}"),
           (220, 0), credentials=AWS_CRED, retryOnFail=True, maxTries=2, waitBetweenTries=3000)
    f.code("One item per message", "q1_split.js", (440, 0))
    f.node("Hand to workflow 1", "httpRequest", 4.2, {
        "method": "POST", "url": "http://127.0.0.1:5678/webhook/soar-guardduty", "sendHeaders": True,
        "headerParameters": {"parameters": [{"name": "X-Soar-Secret", "value": "={{ $env.SOAR_WEBHOOK_SECRET }}"}, {"name": "X-Soar-Via", "value": "sqs"}]},
        "sendBody": True, "contentType": "raw", "rawContentType": "application/json", "body": "={{ $json.body }}",
        "options": {"timeout": 120000}}, (660, 0), onError="continueRegularOutput")
    f.node("Handled?", "if", 2, {"conditions": {"options": {"caseSensitive": True, "leftValue": "", "typeValidation": "loose"},
           "conditions": [{"id": str(uuid.uuid5(NS, "handled")), "leftValue": "={{ ['processed', 'duplicate'].includes($json.status) ? 'yes' : 'no' }}",
                           "rightValue": "yes", "operator": {"type": "string", "operation": "equals"}}], "combinator": "and"}, "options": {}}, (880, 0))
    f.node("SQS: delete message", "httpRequest", 4.2, aws_json_call(sqs, "AmazonSQS.DeleteMessage",
           "={{ JSON.stringify({ QueueUrl: $env.SOAR_SQS_QUEUE_URL, ReceiptHandle: $('One item per message').item.json.receipt_handle }) }}"),
           (1100, -80), credentials=AWS_CRED, retryOnFail=True, maxTries=3, waitBetweenTries=2000)
    f.node("Left on queue for retry", "noOp", 1, {}, (1100, 120))
    f.chain("Every minute", "SQS: receive", "One item per message", "Hand to workflow 1", "Handled?")
    f.link("Handled?", "SQS: delete message", 0)
    f.link("Handled?", "Left on queue for retry", 1)
    f.dump("02-soar-sqs-intake.json")


# --------------------------------------------------------------------------------------------
# 9 · error alert
# --------------------------------------------------------------------------------------------
def build_err():
    f = Flow(ERR_ID, "SOAR 9 · Error alert")
    f.note("## SOAR 9 · Error alert\nRuns when workflow 1 or 2 fails. Writes one line to `data/error-log.jsonl` and tells Slack if "
           "`SLACK_WEBHOOK_URL` is set. A SOAR that fails silently is worse than no SOAR.", (-80, -260), 560, 170)
    f.node("On workflow error", "errorTrigger", 1, {}, (0, 0))
    f.code("Describe error", "e1_error.js", (220, 0))
    f.node("Line to file", "convertToFile", 1.1, {"operation": "toText", "sourceProperty": "line", "options": {"fileName": "error-line.txt"}}, (440, 100))
    f.node("Append error log", "readWriteFile", 1, {"operation": "write", "fileName": FILES + "/error-log.jsonl", "options": {"append": True}}, (660, 100))
    f.node("Slack configured?", "if", 2, if_equals("={{ String($json.slack_live) }}", "true"), (440, -100))
    f.node("Slack: error alert", "httpRequest", 4.2, {"method": "POST", "url": "={{ $env.SLACK_WEBHOOK_URL }}", "sendBody": True,
           "specifyBody": "json", "jsonBody": "={{ JSON.stringify($json.slack_payload) }}", "options": {"timeout": 15000}}, (660, -100),
           onError="continueRegularOutput")
    f.chain("On workflow error", "Describe error", "Line to file", "Append error log")
    f.link("Describe error", "Slack configured?")
    f.link("Slack configured?", "Slack: error alert", 0)
    f.dump("09-soar-error-alert.json")


def embed_lambda():
    """Puts aws/lambda/soar_responder.py into the CloudFormation template (inline code limit is 4096 bytes)."""
    aws = HERE.parent / "aws"
    code = (aws / "lambda" / "soar_responder.py").read_text(encoding="utf-8")
    assert len(code.encode()) <= 4096, "Lambda source is over the 4096-byte inline limit"
    body = "\n".join(("          " + line) if line.strip() else "" for line in code.rstrip().splitlines())
    tpl = (aws / "soar-lab.template.yaml").read_text(encoding="utf-8")
    (aws / "soar-lab.yaml").write_text(tpl.replace("__LAMBDA_CODE__", body), encoding="utf-8", newline="\n")
    print("wrote aws/soar-lab.yaml")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    embed_lambda()
    build_main()
    build_sqs()
    build_err()
