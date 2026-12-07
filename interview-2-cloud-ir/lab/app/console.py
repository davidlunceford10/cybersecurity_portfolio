"""The lab's web console (port 8081): one page per AWS console you would have used.

  ?view=findings  -> GuardDuty findings
  ?view=trail     -> CloudTrail event history (filter with &user=NAME)
  ?view=assets    -> EC2 instances (network = security group, IR status)
  ?view=iam       -> IAM users and access keys
  ?view=response  -> the responder's log (Lambda / CloudWatch Logs)
  ?view=evidence  -> evidence cases, hashes and chain of custody
  ?view=timeline  -> everything merged in time order (your incident timeline)
"""
import html, json, os

from common import (AUDIT_LOG, CUSTODY_LOG, DATA, EVIDENCE, FINDINGS_LOG, IAM_FILE, RESPONSE_LOG,
                    config, load_json, read_jsonl)

VIEWS = [("findings", "Findings"), ("trail", "Audit trail"), ("assets", "Instances"), ("iam", "IAM keys"),
         ("response", "Responder log"), ("evidence", "Evidence"), ("timeline", "Timeline")]

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f2f3f3;color:#16191f;font-size:14px}
header{background:#232f3e;color:#fff;padding:10px 20px;display:flex;gap:18px;align-items:center}
header b{font-size:16px;margin-right:12px} header a{color:#d5dbdb;text-decoration:none;padding:4px 8px;border-radius:4px}
header a.on{background:#ff9900;color:#16191f;font-weight:600}
main{padding:18px 24px} h2{margin:4px 0 4px} .sub{color:#545b64;margin-bottom:12px}
table{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 2px #0002}
th{background:#fafafa;text-align:left;padding:8px;border-bottom:2px solid #eaeded;font-size:13px}
td{padding:7px 8px;border-bottom:1px solid #eaeded;vertical-align:top;font-size:13px}
code{font-family:Consolas,monospace;font-size:12px}
.b{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600}
.high{background:#d13212;color:#fff}.med{background:#ff9900}.low{background:#eaeded}
.ok{background:#1d8102;color:#fff}.bad{background:#d13212;color:#fff}.warn{background:#ff9900}
.demo{background:#0073bb;color:#fff} .clock{margin-left:auto;color:#d5dbdb;font-size:12px}
"""


def esc(x):
    return html.escape("" if x is None else str(x))


def sev_badge(s):
    s = float(s or 0)
    cls = "high" if s >= 7 else "med" if s >= 4 else "low"
    word = "High" if s >= 7 else "Medium" if s >= 4 else "Low"
    return f"<span class='b {cls}'>{word} {s:.1f}</span>"


def table(headers, rows):
    h = "".join(f"<th>{esc(x)}</th>" for x in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    if not rows:
        body = f"<tr><td colspan='{len(headers)}'><i>Nothing yet.</i></td></tr>"
    return f"<table><tr>{h}</tr>{body}</table>"


def v_findings(q):
    rows = []
    for f in reversed(read_jsonl(FINDINGS_LOG)):
        res = f.get("resource", {})
        target = res.get("containerDetails", {}).get("name") or res.get("accessKeyDetails", {}).get("accessKeyId", "")
        title = esc(f.get("title"))
        if f.get("demo"):
            title = "<span class='b demo'>DEMO</span> " + title
        rows.append([esc(f.get("createdAt")), sev_badge(f.get("severity")), f"<code>{esc(f.get('type'))}</code>",
                     title, esc(res.get("resourceType")) + "<br><code>" + esc(target) + "</code>",
                     "<code>" + esc(f.get("id", "")[:13]) + "</code>"])
    cfg = config()
    mode = "AUTOMATIC" if cfg.get("auto_response") else "ANALYST APPROVAL"
    return ("Findings", f"Threats the detector found (GuardDuty). Response mode: <b>{mode}</b>, "
            f"auto-act at severity &ge; {cfg.get('min_auto_severity')}",
            table(["Created (UTC)", "Severity", "Finding type", "Title", "Resource", "Finding ID"], rows))


def v_trail(q):
    user = q.get("user", "")
    rows = []
    for e in reversed(read_jsonl(AUDIT_LOG)):
        ui = e.get("userIdentity", {})
        name = ui.get("userName") or "(invalid key)"
        if user and user not in (name, ui.get("accessKeyId")):
            continue
        err = e.get("errorCode")
        badge = f"<span class='b bad'>{esc(err)}</span>" if err else "<span class='b ok'>Success</span>"
        rows.append([esc(e.get("eventTime")), "<b>" + esc(e.get("eventName")) + "</b>", esc(name),
                     "<code>" + esc(ui.get("accessKeyId")) + "</code>", esc(e.get("sourceIPAddress")), badge,
                     "<code>" + esc(json.dumps(e.get("requestParameters"))) + "</code>" if e.get("requestParameters") else ""])
    sub = "Every API call, allowed or denied (CloudTrail event history)." + \
          (f" Filtered to user <b>{esc(user)}</b>. <a href='?view=trail'>clear</a>" if user else
           " Filter: <a href='?view=trail&user=ir-demo-compromised-user'>attacker key</a> &middot; "
           "<a href='?view=trail&user=ir-responder'>responder</a>")
    return "Audit trail", sub, table(["Event time (UTC)", "Event name", "User", "Access key", "Source IP",
                                      "Result", "Request"], rows)


def v_assets(q):
    assets = load_json(os.path.join(DATA, "assets.json"), {"containers": [], "updated": ""})
    rows = []
    for c in assets["containers"]:
        nets = c.get("networks", [])
        quarantined = nets == ["ir-quarantine-net"]
        status = "<span class='b bad'>QUARANTINED</span>" if quarantined else "<span class='b ok'>Normal</span>"
        hold = "<span class='b warn'>LEGAL HOLD</span>" if c.get("hold") else ""
        rows.append(["<b>" + esc(c["name"]) + "</b>", esc(c.get("state")), "<br>".join(esc(n) for n in nets),
                     esc(c.get("ip")), status + " " + hold, esc(c.get("role"))])
    return ("Instances", f"Workloads and their network (= security group). Updated {esc(assets.get('updated'))}",
            table(["Name", "State", "Network", "IP", "IR status", "Role"], rows))


def v_iam(q):
    data = load_json(IAM_FILE, {"users": []})
    rows = []
    for u in data["users"]:
        for k in u["keys"]:
            st = k["status"]
            rows.append([esc(u["userName"]), esc(u["path"]), "<code>" + esc(k["accessKeyId"]) + "</code>",
                         f"<span class='b {'ok' if st == 'Active' else 'bad'}'>{esc(st)}</span>",
                         "<code>" + esc(json.dumps(u["policy"])) + "</code>" if u["policy"] else "<i>no permissions</i>"])
    return "IAM users and access keys", "Secrets are never shown.", \
        table(["User", "Path", "Access key ID", "Status", "Permissions policy"], rows)


def v_response(q):
    rows = []
    for r in reversed(read_jsonl(RESPONSE_LOG)):
        a = r.get("action", "")
        cls = {"CONTAINED": "bad", "PRESERVED": "warn", "DOCUMENTED": "ok", "DONE": "ok"}.get(a, "low")
        rows.append([esc(r.get("time")), f"<span class='b {cls}'>{esc(a)}</span>", esc(r.get("msg")),
                     "<code>" + esc((r.get("finding_id") or "")[:13]) + "</code>"])
    return "Responder log", "What the automation did, step by step (Lambda log in CloudWatch).", \
        table(["Time (UTC)", "Action", "Detail", "Finding ID"], rows)


def v_evidence(q):
    rows = []
    if os.path.isdir(EVIDENCE):
        for case in sorted(os.listdir(EVIDENCE), reverse=True):
            p = os.path.join(EVIDENCE, case, "case.json")
            if not os.path.exists(p):
                continue
            c = load_json(p, {})
            items = "<br>".join(f"<code>{esc(i['file'])}</code> sha256 <code>{esc(i['sha256'][:16])}&hellip;</code>"
                                for i in c.get("evidence", []))
            hold = "<span class='b warn'>LEGAL HOLD</span>" if os.path.exists(os.path.join(EVIDENCE, case, "LEGAL_HOLD")) else ""
            rows.append(["<b>" + esc(case) + "</b> " + hold, esc(c.get("finding", {}).get("type")),
                         esc(c.get("resource")), items, esc(c.get("snapshot_image", ""))])
    custody = read_jsonl(CUSTODY_LOG)
    crow = [[esc(x.get("time")), esc(x.get("case")), esc(x.get("action")), esc(x.get("by")),
             "<code>" + esc(x.get("item")) + "</code>", "<code>" + esc((x.get("sha256") or "")[:16]) + "</code>"]
            for x in reversed(custody)]
    return ("Evidence", "Cases, files and SHA-256 hashes. Below: the chain-of-custody log.",
            table(["Case", "Finding", "Resource", "Evidence files", "Snapshot image"], rows) + "<h3>Chain of custody</h3>" +
            table(["Time (UTC)", "Case", "Action", "By", "Item", "SHA-256"], crow))


def timeline_events():
    ev = []
    for e in read_jsonl(AUDIT_LOG):
        ui = e.get("userIdentity", {})
        who = ui.get("userName") or ui.get("accessKeyId")
        ev.append((e["eventTime"], "AUDIT", f"{who} called {e['eventName']} from {e.get('sourceIPAddress')}"
                   + (f" -> {e['errorCode']}" if e.get("errorCode") else " -> Success")))
    for f in read_jsonl(FINDINGS_LOG):
        ev.append((f["createdAt"], "FINDING", f"{f['type']} (severity {f['severity']}) {f['title']}"))
    for r in read_jsonl(RESPONSE_LOG):
        if r.get("action") not in ("RECEIVED",):
            ev.append((r["time"], "RESPONSE " + r.get("action", ""), r.get("msg", "")))
    first_beacon = {}
    for b in read_jsonl(os.path.join(DATA, "logs", "dns-flow.jsonl")):
        if b.get("malicious") and b["src"] not in first_beacon:
            first_beacon[b["src"]] = b
            ev.append((b["time"], "NETWORK", f"{b['src']} contacted {b['domain']} (first beacon)"))
    return sorted(ev, key=lambda e: e[0])


def v_timeline(q):
    rows = [[esc(t), "<b>" + esc(k) + "</b>", esc(m)] for t, k, m in timeline_events()]
    return "Incident timeline", "Audit trail + findings + responses merged in time order.", \
        table(["Time (UTC)", "Source", "What happened"], rows)


def render(q):
    view = q.get("view", "findings")
    fn = {"findings": v_findings, "trail": v_trail, "assets": v_assets, "iam": v_iam, "response": v_response,
          "evidence": v_evidence, "timeline": v_timeline}.get(view, v_findings)
    title, sub, body = fn(q)
    nav = "".join(f"<a class='{'on' if k == view else ''}' href='?view={k}'>{n}</a>" for k, n in VIEWS)
    from common import now
    return (f"<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='refresh' content='4'>"
            f"<title>IR Lab Console - {esc(title)}</title><style>{CSS}</style></head><body>"
            f"<header><b>IR Lab Console</b>{nav}<span class='clock'>{now()} UTC</span></header>"
            f"<main><h2>{esc(title)}</h2><div class='sub'>{sub}</div>{body}</main></body></html>")
