"""Threat detection (stands in for GuardDuty / Security Command Center).

Watches two log sources, like GuardDuty does, and raises a FINDING when a rule matches:
  1. Audit trail (CloudTrail):  3+ AccessDenied calls from one access key within 2 minutes
     = someone is testing what a stolen key can do (reconnaissance).
  2. DNS / flow logs:  a workload contacts a domain on the threat-intelligence list
     = the server is infected and talking to a command-and-control (C2) server.
Each finding is saved to logs/findings.jsonl and published to the event bus.
"""
import datetime, json, os, time, urllib.request, uuid

from common import AUDIT_LOG, FINDINGS_LOG, FLOW_LOG, append_jsonl, now, read_jsonl

EVENT_BUS = "http://ir-demo-responder:9000/events"
DENIED_THRESHOLD, WINDOW_SECONDS = 3, 120


def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%fZ").timestamp()


class Tail:
    """Read only the lines added to a file since last time (starts at the current end)."""
    def __init__(self, path):
        self.path, self.pos = path, os.path.getsize(path) if os.path.exists(path) else 0

    def new(self):
        if not os.path.exists(self.path):
            return []
        size = os.path.getsize(self.path)
        if size < self.pos:      # file was reset
            self.pos = 0
        with open(self.path, "rb") as f:
            f.seek(self.pos)
            chunk = f.read()
        end = chunk.rfind(b"\n") + 1
        self.pos += end
        return [json.loads(l) for l in chunk[:end].decode().splitlines() if l.strip()]


def publish(finding):
    append_jsonl(FINDINGS_LOG, finding)
    print(f"detector: FINDING {finding['type']} sev={finding['severity']} -> event bus", flush=True)
    env = {"source": "ir.detector", "detail-type": "Finding", "time": now(), "detail": finding}
    for attempt in range(5):
        try:
            urllib.request.urlopen(urllib.request.Request(EVENT_BUS, data=json.dumps(env).encode(),
                                   headers={"Content-Type": "application/json"}), timeout=10).read()
            return
        except Exception as e:
            print(f"detector: event bus not reachable ({e}), retrying", flush=True)
            time.sleep(2)


def finding(ftype, severity, title, description, resource, evidence):
    t = now()
    return {"schemaVersion": "2.0", "id": uuid.uuid4().hex, "type": ftype, "severity": severity,
            "title": title, "description": description, "createdAt": t, "updatedAt": t,
            "resource": resource, "service": {"serviceName": "ir-detector", "evidence": evidence}}


def main():
    audit, flows = Tail(AUDIT_LOG), Tail(FLOW_LOG)
    reported = {f.get("dedupe") for f in read_jsonl(FINDINGS_LOG)}
    denied = {}
    print("detector: watching audit trail and DNS/flow logs", flush=True)
    while True:
        for e in audit.new():
            if e.get("errorCode") != "AccessDenied":
                continue
            key = e["userIdentity"].get("accessKeyId")
            hits = [x for x in denied.get(key, []) if ts(e["eventTime"]) - ts(x["eventTime"]) <= WINDOW_SECONDS] + [e]
            denied[key] = hits
            dedupe = "recon:" + key
            if len(hits) >= DENIED_THRESHOLD and dedupe not in reported:
                reported.add(dedupe)
                user = e["userIdentity"].get("userName")
                f = finding("Recon:IAMUser/AccessDeniedBurst", 7.5,
                            f"Access key {key} made {len(hits)} denied API calls in {WINDOW_SECONDS}s",
                            f"User {user} tried {', '.join(x['eventName'] for x in hits)} from "
                            f"{e['sourceIPAddress']} and was denied each time. This looks like an attacker "
                            "testing a stolen key.",
                            {"resourceType": "AccessKey",
                             "accessKeyDetails": {"accessKeyId": key, "userName": user, "userType": "IAMUser"}},
                            {"sourceIPAddress": e["sourceIPAddress"], "calls": [x["eventName"] for x in hits]})
                f["dedupe"] = dedupe
                publish(f)
        for b in flows.new():
            if not b.get("malicious"):
                continue
            dedupe = "c2:" + b["src"]
            if dedupe in reported:
                continue
            reported.add(dedupe)
            f = finding("Backdoor:Container/C&CActivity.B!DNS", 8.0,
                        f"Workload at {b['src']} is contacting known C2 domain {b['domain']}",
                        "A workload queried a domain on the threat-intelligence list for command-and-control "
                        "servers. It is probably infected and taking orders from an attacker.",
                        {"resourceType": "Container", "containerDetails": {"ipAddress": b["src"]}},
                        {"domain": b["domain"], "firstSeen": b["time"]})
            f["dedupe"] = dedupe
            publish(f)
        time.sleep(1)


if __name__ == "__main__":
    main()
