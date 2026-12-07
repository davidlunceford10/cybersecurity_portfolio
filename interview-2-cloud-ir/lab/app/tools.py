"""Helper commands the shell scripts run inside the responder container.

  tools.py status                 one-screen before/after view
  tools.py simulate container|key send a labelled [DEMO] finding through the event bus
  tools.py approve <id-prefix>    analyst approves a pending finding
  tools.py mode auto|approve      switch response mode
  tools.py log <finding-prefix>   wait for and print the responder log of one finding
  tools.py timeline               merged incident timeline
  tools.py leastpriv              prove the responder can't touch the admin key
"""
import json, os, sys, time, urllib.error, urllib.request, uuid
import datetime

from common import (CONFIG_FILE, DATA, EVIDENCE, FLOW_LOG, IAM_FILE, PENDING, RESPONSE_LOG, config, load_json,
                    now, read_jsonl, save_json)

BUS = "http://localhost:9000/events"


def post(envelope):
    req = urllib.request.Request(BUS, data=json.dumps(envelope).encode(), headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=10).read())


def show_log(prefix, wait=90, since=""):
    deadline = time.time() + float(wait)
    rows = []
    while time.time() < deadline:
        rows = [r for r in read_jsonl(RESPONSE_LOG)
                if r.get("finding_id", "").startswith(prefix) and r["time"] >= since]
        if any(r["action"] == "DONE" for r in rows):
            break
        time.sleep(1)
    print(f"\n--- Responder log for finding {prefix[:8]} ---")
    for r in rows:
        print(f"{r['time'][11:23]}  {r['action']:<16} {r['msg']}")
    if not rows:
        print("(nothing yet: check ./logs.sh)")


def simulate(kind):
    fid = "demo" + uuid.uuid4().hex[:28]
    if kind == "container":
        f = {"type": "Backdoor:Container/C&CActivity.B!DNS", "severity": 8.0,
             "title": "[DEMO] ir-demo-victim is querying a known command-and-control domain",
             "resource": {"resourceType": "Container", "containerDetails": {"name": "ir-demo-victim"}}}
    elif kind == "key":
        f = {"type": "UnauthorizedAccess:IAMUser/MaliciousIPCaller", "severity": 8.0,
             "title": "[DEMO] Stolen access key LABKIRDEMOSTOLEN0001 used from a malicious IP",
             "resource": {"resourceType": "AccessKey", "accessKeyDetails": {
                 "accessKeyId": "LABKIRDEMOSTOLEN0001", "userName": "ir-demo-compromised-user", "userType": "IAMUser"}}}
    else:
        sys.exit("usage: simulate container|key")
    f.update({"id": fid, "createdAt": now(), "updatedAt": now(), "demo": True,
              "description": "Simulated finding sent by the analyst for the demo. Same path as a real one.",
              "service": {"serviceName": "ir-demo-simulator"}})
    from common import FINDINGS_LOG, append_jsonl
    append_jsonl(FINDINGS_LOG, f)
    print(f"Sending [DEMO] finding {fid[:8]} ({f['type']}) to the event bus...")
    post({"source": "ir.demo", "detail-type": "Finding", "time": now(), "detail": f})
    show_log(fid)


def approve(prefix):
    files = [p for p in os.listdir(PENDING)] if os.path.isdir(PENDING) else []
    match = [p for p in files if p.startswith(prefix)] if prefix != "latest" else \
        sorted(files, key=lambda p: os.path.getmtime(os.path.join(PENDING, p)))[-1:]
    if not match:
        sys.exit(f"No pending finding starts with '{prefix}'. Pending: {', '.join(p[:8] for p in files) or 'none'}")
    path = os.path.join(PENDING, match[0])
    f = load_json(path, {})
    os.remove(path)
    print(f"Approving finding {f['id'][:8]} ({f['type']})...")
    start = now()
    post({"source": "ir.analyst", "detail-type": "Finding", "time": now(), "detail": f,
          "approvedBy": "David (on-call analyst)"})
    show_log(f["id"], since=start)


def mode(m):
    cfg = config()
    if m not in ("auto", "approve"):
        sys.exit("usage: mode auto|approve")
    cfg["auto_response"] = m == "auto"
    save_json(CONFIG_FILE, cfg)
    print("Response mode:", "AUTOMATIC (contain in seconds, no human)" if m == "auto"
          else "ANALYST APPROVAL (detector waits for ./approve.sh)")


def status():
    def line(label, value):
        print(f"  {label:<34} {value}")
    import subprocess
    print(f"=== IR DEMO STATUS  {now()} UTC ===")
    try:
        code = urllib.request.urlopen("http://ir-demo-edge:8080/", timeout=6).status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        code = "no answer"
    line("Website (public, via port 8080)", "REACHABLE (HTTP 200)" if code == 200 else f"NOT REACHABLE (HTTP {code})")
    r = subprocess.run(["docker", "inspect", "ir-demo-victim"], capture_output=True, text=True)
    if r.returncode == 0:
        info = json.loads(r.stdout)[0]
        nets = sorted(info["NetworkSettings"]["Networks"])
        q = nets == ["ir-quarantine-net"]
        line("Victim state", info["State"]["Status"] + (" (memory preserved)" if q else ""))
        line("Victim network (security group)", ", ".join(nets) + ("  <-- QUARANTINED" if q else ""))
    beacons = [b for b in read_jsonl(FLOW_LOG) if b.get("malicious")]
    if beacons:
        last = datetime.datetime.strptime(beacons[-1]["time"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=datetime.timezone.utc)
        ago = (datetime.datetime.now(datetime.timezone.utc) - last).total_seconds()
        line("Malware beacons to C2 domain", f"{len(beacons)} total, last one {ago:.0f}s ago"
             + ("  <-- STOPPED" if ago > 4.5 else "  <-- ACTIVE"))
    else:
        line("Malware beacons to C2 domain", "none (server not infected)")
    data = load_json(IAM_FILE, {"users": []})
    for u in data["users"]:
        if u["userName"] == "ir-demo-compromised-user":
            line("Stolen key LABKIRDEMOSTOLEN0001", u["keys"][0]["status"])
    cases = sorted(os.listdir(EVIDENCE)) if os.path.isdir(EVIDENCE) else []
    cases = [c for c in cases if c.startswith("IR-")]
    line("Evidence cases", ", ".join(cases) if cases else "none")
    for c in cases:
        cj = load_json(os.path.join(EVIDENCE, c, "case.json"), {})
        hold = os.path.exists(os.path.join(EVIDENCE, c, "LEGAL_HOLD"))
        line("  legal hold / snapshot", f"{'ON' if hold else 'off'} / {cj.get('snapshot_image', '(in progress)')}")
    cfg = config()
    line("Response mode", ("AUTOMATIC" if cfg.get("auto_response") else "ANALYST APPROVAL")
         + f", acts at severity >= {cfg.get('min_auto_severity')}")


def watch(type_part, since, seconds="20"):
    """Wait for a NEW finding whose type contains type_part, then show what the responder did."""
    deadline = time.time() + float(seconds)
    from common import FINDINGS_LOG
    while time.time() < deadline:
        new = [f for f in read_jsonl(FINDINGS_LOG) if type_part in f.get("type", "") and f["createdAt"] > since]
        if new:
            f = new[-1]
            print(f"\nDETECTOR raised finding {f['id'][:8]}: {f['type']} (severity {f['severity']})")
            print(f"  {f['title']}")
            show_log(f["id"])
            return
        time.sleep(1)
    print("\n(No new finding. That's expected if this threat was already handled.)")


def timeline():
    import console
    print(f"=== INCIDENT TIMELINE (UTC) ===")
    for t, k, m in console.timeline_events():
        print(f"{t[11:23]}  {k:<22} {m}")


def leastpriv():
    import responder
    print("The responder's key tries to deactivate the ADMIN key (it should be refused):")
    code, body = responder.cloud("iam:UpdateAccessKey", {"UserName": "admin", "AccessKeyId": "LABKADMIN00000000001",
                                                         "Status": "Inactive"})
    print(f"  -> HTTP {code}: {body.get('Error', body)}")
    print("Its policy only allows iam:UpdateAccessKey on user/ir-demo/* (least privilege).")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["status"]
    {"status": lambda: status(), "simulate": lambda: simulate(*args), "approve": lambda: approve(*args),
     "mode": lambda: mode(*args), "watch": lambda: watch(*args), "now": lambda: print(now()), "log": lambda: show_log(*args), "timeline": lambda: timeline(),
     "leastpriv": lambda: leastpriv()}[cmd]()
