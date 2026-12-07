"""Shared helpers: time, JSON-lines logs, paths."""
import datetime, json, os, threading

DATA = os.environ.get("DATA_DIR", "/data")
LOGS = os.path.join(DATA, "logs")
AUDIT_LOG = os.path.join(LOGS, "audit-trail.jsonl")      # like CloudTrail
FLOW_LOG = os.path.join(LOGS, "dns-flow.jsonl")           # like DNS / VPC flow logs
FINDINGS_LOG = os.path.join(LOGS, "findings.jsonl")       # like GuardDuty findings
RESPONSE_LOG = os.path.join(LOGS, "responder.jsonl")      # like the Lambda's CloudWatch log
CUSTODY_LOG = os.path.join(DATA, "evidence", "chain-of-custody.jsonl")
IAM_FILE = os.path.join(DATA, "iam.json")
CONFIG_FILE = os.path.join(DATA, "config.json")
EVIDENCE = os.path.join(DATA, "evidence")
PENDING = os.path.join(DATA, "pending")

_lock = threading.Lock()


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def append_jsonl(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with _lock, open(path, "a") as f:
        f.write(json.dumps(obj) + "\n")


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=2)
    os.replace(tmp, path)


def config():
    return load_json(CONFIG_FILE, {"auto_response": True, "min_auto_severity": 7.0})
