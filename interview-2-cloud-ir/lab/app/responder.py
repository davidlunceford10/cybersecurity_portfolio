"""Automated incident responder (stands in for the AWS Lambda function / a Cloud Run function).

handler(event) runs Playbook #2 automatically:
  Workload finding (infected server):
    CONTAIN    move it to the quarantine network (no inbound, no outbound, no internet)
    PRESERVE   legal hold (cleanup refuses to delete it), capture volatile data (processes,
               connections) while it is still running, snapshot the disk (docker commit) and
               export it as a file with a SHA-256 hash
    DOCUMENT   case file + chain-of-custody log + original networks (so it can be restored)
  Access-key finding (stolen key):
    CONTAIN    deactivate the key through the cloud API (not delete: the key ID is evidence)
Every step is logged as JSON to logs/responder.jsonl (the "CloudWatch log").

Guardrails: only acts on resources labelled ir-demo.project=ir-demo with role "workload",
and only on findings at or above the severity threshold when auto-response is on.
"""
import datetime, hashlib, json, os, subprocess, threading, urllib.error, urllib.request

from common import (CUSTODY_LOG, EVIDENCE, PENDING, RESPONSE_LOG, append_jsonl, config, now, save_json)

PROD_NET, QUARANTINE_NET = "ir-demo-net", "ir-quarantine-net"
CLOUD_API = "http://ir-demo-cloudapi:8000/api"
KEY_ID = os.environ.get("RESPONDER_KEY_ID", "")
SECRET = os.environ.get("RESPONDER_SECRET", "")
WHO = "ir-responder (automation)"


def docker(*args, check=True):
    r = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or r.stdout.strip())
    return r.stdout


def ensure_quarantine_network():
    if docker("network", "ls", "--filter", f"name=^{QUARANTINE_NET}$", "--format", "{{.Name}}").strip() != QUARANTINE_NET:
        docker("network", "create", "--internal", "--label", "ir-demo.project=ir-demo", QUARANTINE_NET)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class Run:
    """One invocation: logs every step with the finding ID (like a Lambda request ID)."""
    def __init__(self, finding):
        self.fid = finding.get("id", "unknown")
        self.steps = []

    def log(self, action, msg, **extra):
        rec = {"time": now(), "finding_id": self.fid, "action": action, "msg": msg, **extra}
        append_jsonl(RESPONSE_LOG, rec)
        print(json.dumps(rec), flush=True)
        self.steps.append(rec)


_seen, _seen_lock = set(), threading.Lock()


def handler(event):
    f = event.get("detail", {})
    key = (f.get("id"), event.get("source"))
    with _seen_lock:            # the same delivery twice does nothing (idempotent)
        if key in _seen:
            return {"finding_id": f.get("id"), "steps": ["DUPLICATE_IGNORED"]}
        _seen.add(key)
    run = Run(f)
    res = f.get("resource", {})
    rtype = res.get("resourceType")
    sev = float(f.get("severity", 0) or 0)
    cfg = config()
    run.log("RECEIVED", f"{f.get('type')} severity {sev} on {rtype} (source {event.get('source')})",
            finding_type=f.get("type"), severity=sev)
    approved = event.get("source") == "ir.analyst"
    if not approved and sev < float(cfg.get("min_auto_severity", 7)):
        run.log("NOTIFY_ONLY", f"Severity {sev} is below the auto-response threshold "
                               f"{cfg.get('min_auto_severity')}. An analyst reviews it per Playbook #2.")
        return finish(run, f)
    if not approved and not cfg.get("auto_response", True):
        os.makedirs(PENDING, exist_ok=True)
        save_json(os.path.join(PENDING, run.fid + ".json"), f)
        run.log("PENDING_APPROVAL", f"Approval mode is on. Waiting for an analyst: ./approve.sh {run.fid[:8]}")
        return finish(run, f)
    if approved:
        run.log("APPROVED", f"Analyst approved the response ({event.get('approvedBy', 'analyst')})")
    try:
        if rtype == "Container":
            contain_workload(run, f, res.get("containerDetails", {}))
        elif rtype == "AccessKey":
            disable_key(run, f, res.get("accessKeyDetails", {}))
        else:
            run.log("MANUAL", f"No automation for resource type {rtype}. Handle manually per Playbook #2.")
    except Exception as e:   # one failure must not stop the logging
        run.log("ERROR", f"{type(e).__name__}: {e}")
    return finish(run, f)


def finish(run, f):
    run.log("DONE", f"Finished handling finding {run.fid[:8]}")
    return {"finding_id": run.fid, "steps": [s["action"] for s in run.steps]}


# ---------------------------------------------------------------- workload (server) response
def find_workload(details):
    """Map the finding's IP address or name to a container, like GuardDuty maps a flow to an instance."""
    name = details.get("name")
    if not name and details.get("ipAddress"):
        net = json.loads(docker("network", "inspect", PROD_NET))[0]
        for c in net.get("Containers", {}).values():
            if c["IPv4Address"].split("/")[0] == details["ipAddress"]:
                name = c["Name"]
    if not name:
        return None
    out = subprocess.run(["docker", "inspect", name], capture_output=True, text=True)
    return json.loads(out.stdout)[0] if out.returncode == 0 else None


def contain_workload(run, f, details):
    info = find_workload(details)
    if not info:
        run.log("SKIPPED", f"Resource {details} does not exist (sample finding?). Nothing to contain.")
        return
    name = info["Name"].lstrip("/")
    labels = info["Config"]["Labels"] or {}
    if labels.get("ir-demo.project") != "ir-demo" or labels.get("ir-demo.role") != "workload":
        run.log("SKIPPED", f"Guardrail: {name} is not a lab workload (role={labels.get('ir-demo.role')}). "
                           "The responder only touches resources labelled as workloads.")
        return
    networks = sorted(info["NetworkSettings"]["Networks"])
    if networks == [QUARANTINE_NET]:
        run.log("SKIPPED", f"{name} is already quarantined. Nothing to do (idempotent).")
        return
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    case = f"IR-{stamp}-{name}"
    case_dir = os.path.join(EVIDENCE, case)
    os.makedirs(case_dir, exist_ok=True)

    # 1. CONTAIN first: stop the bleeding. (Like swapping in the empty quarantine security group.)
    ensure_quarantine_network()
    docker("network", "connect", QUARANTINE_NET, name)
    for n in networks:
        docker("network", "disconnect", n, name)
    run.log("CONTAINED", f"{name} moved from {', '.join(networks)} to {QUARANTINE_NET}: no inbound, no outbound, "
                         "no internet. It keeps running, so memory evidence is preserved.", resource=name)

    # 2. PRESERVE: legal hold = the lab's termination protection.
    with open(os.path.join(case_dir, "LEGAL_HOLD"), "w") as h:
        h.write(f"Evidence for finding {run.fid}. Do not delete. Placed {now()} by {WHO}.\n")
    run.log("PRESERVED", f"Legal hold placed on {name}: cleanup refuses to delete it until the hold is released.")

    # 3. PRESERVE volatile data first (order of volatility): processes and connections live in RAM.
    evidence = []
    vol = os.path.join(case_dir, "volatile.txt")
    with open(vol, "w") as v:
        v.write(f"# Volatile data from {name}, captured {now()} by {WHO}\n\n## Processes (docker top)\n")
        v.write(docker("top", name, check=False))
        v.write("\n## Network connections (/proc/net/tcp)\n")
        v.write(docker("exec", name, "cat", "/proc/net/tcp", check=False))
    evidence.append(record(case, "volatile.txt", vol, "Captured running processes and network connections"))
    insp = os.path.join(case_dir, "inspect.json")
    with open(insp, "w") as i:
        i.write(json.dumps(info, indent=2))
    evidence.append(record(case, "inspect.json", insp, "Saved full configuration (before quarantine)"))

    # 4. PRESERVE the disk: snapshot (like an EBS snapshot) and optional full export with a hash.
    image = f"ir-evidence/{name}:{case.lower()}"
    docker("commit", "--change", f"LABEL ir-evidence.finding={run.fid}", "--change",
           f"LABEL ir-evidence.case={case}", name, image)
    run.log("PRESERVED", f"Disk snapshot saved as image {image} (like an EBS snapshot).", snapshot=image)
    if os.environ.get("EXPORT_FS", "1") == "1":
        tar = os.path.join(case_dir, "filesystem.tar")
        docker("export", "-o", tar, name)
        evidence.append(record(case, "filesystem.tar", tar, "Exported full filesystem (forensic image)"))
        run.log("PRESERVED", f"Full filesystem exported to evidence/{case}/filesystem.tar, "
                             f"sha256 {evidence[-1]['sha256'][:16]}...")

    # 5. DOCUMENT: the case file is the label on the evidence bag.
    save_json(os.path.join(case_dir, "case.json"), {
        "case": case, "created": now(), "by": WHO, "finding": f, "resource": name,
        "original_networks": networks, "quarantine_network": QUARANTINE_NET,
        "snapshot_image": image, "evidence": evidence,
        "restore": f"docker network connect {' '.join(networks)} {name} && docker network disconnect {QUARANTINE_NET} {name}"})
    run.log("DOCUMENTED", f"Case {case} written: finding, original networks (for restore), evidence list and "
                          f"hashes. Chain of custody updated.", case=case)


def record(case, label, path, action):
    digest = sha256(path)
    append_jsonl(CUSTODY_LOG, {"time": now(), "case": case, "action": action, "by": WHO,
                               "item": label, "sha256": digest, "bytes": os.path.getsize(path)})
    return {"file": label, "sha256": digest, "bytes": os.path.getsize(path)}


# ---------------------------------------------------------------- access key response
def cloud(action, params):
    req = urllib.request.Request(CLOUD_API, method="POST",
                                 data=json.dumps({"Action": action, "Params": params}).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "ir-responder/1.0",
                                          "X-Access-Key-Id": KEY_ID, "X-Secret-Access-Key": SECRET})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def disable_key(run, f, details):
    key, user = details.get("accessKeyId"), details.get("userName")
    if not key or not user:
        run.log("SKIPPED", "Finding has no access key or user name.")
        return
    code, body = cloud("iam:UpdateAccessKey", {"UserName": user, "AccessKeyId": key, "Status": "Inactive"})
    if code == 200:
        run.log("CONTAINED", f"Access key {key} of {user} set to Inactive. Not deleted: the key ID ties every "
                             "audit-trail event to the attacker.", resource=key)
        append_jsonl(CUSTODY_LOG, {"time": now(), "case": f"KEY-{key}", "action": "Deactivated stolen access key",
                                   "by": WHO, "item": key, "sha256": "", "bytes": 0})
        run.log("DOCUMENTED", f"Key status change recorded in the chain-of-custody log and the audit trail.")
    else:
        run.log("ERROR", f"Could not deactivate {key}: {body.get('Error', {}).get('Code')} "
                         f"{body.get('Error', {}).get('Message', '')}")
