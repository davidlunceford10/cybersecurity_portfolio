"""The lab's "cloud control plane".

Plays three AWS roles at once:
  * IAM      - users, access keys and permission policies (data/iam.json)
  * the API  - every action is one API call, checked against the caller's policy
  * CloudTrail - every call (allowed or denied) is written to logs/audit-trail.jsonl
It also serves the web console on port 8081 (see console.py).
"""
import fnmatch, json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from common import AUDIT_LOG, IAM_FILE, append_jsonl, load_json, now, save_json
import console

SEED_IAM = {
    "users": [
        {"userName": "admin", "path": "/",
         "keys": [{"accessKeyId": "LABKADMIN00000000001", "secret": "admin-secret-demo", "status": "Active"}],
         "policy": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]},
        # The identity the attacker stole (its key "leaked in a public GitHub commit").
        # It has NO permissions, exactly like ir-demo-compromised-user in the AWS version.
        {"userName": "ir-demo-compromised-user", "path": "/ir-demo/",
         "keys": [{"accessKeyId": "LABKIRDEMOSTOLEN0001", "secret": "stolen-secret-demo", "status": "Active"}],
         "policy": []},
        # The automated responder. Least privilege: it may ONLY change keys of /ir-demo/ users.
        {"userName": "ir-responder", "path": "/ir-automation/",
         "keys": [{"accessKeyId": "LABKIRRESPONDER00001", "secret": "responder-secret-demo", "status": "Active"}],
         "policy": [{"Effect": "Allow", "Action": ["iam:UpdateAccessKey", "iam:ListAccessKeys"],
                     "Resource": ["user/ir-demo/*"]}]},
    ]
}

INVENTORY = {
    "ec2:DescribeInstances": {"Instances": [{"InstanceId": "web-01", "Name": "ir-demo-victim", "State": "running"}]},
    "s3:ListBuckets": {"Buckets": [{"Name": "ir-demo-customer-data"}]},
}


def iam():
    data = load_json(IAM_FILE, None)
    if data is None:
        data = json.loads(json.dumps(SEED_IAM))
        save_json(IAM_FILE, data)
    return data


def find_key(data, key_id):
    for u in data["users"]:
        for k in u["keys"]:
            if k["accessKeyId"] == key_id:
                return u, k
    return None, None


def allowed(user, action, resource):
    for st in user["policy"]:
        if st["Effect"] != "Allow":
            continue
        if any(fnmatch.fnmatch(action, a) for a in st["Action"]) and \
           any(fnmatch.fnmatch(resource, r) for r in st["Resource"]):
            return True
    return False


def call(action, params, key_id, secret, source_ip, agent):
    """Run one API call. Returns (http_status, body). Always writes an audit event."""
    data = iam()
    event = {"eventTime": now(), "eventSource": action.split(":")[0] + ".lab", "eventName": action.split(":")[-1],
             "awsRegion": "lab-1", "sourceIPAddress": source_ip, "userAgent": agent,
             "requestParameters": params or None, "userIdentity": {"type": "Unknown", "accessKeyId": key_id}}
    user, key = find_key(data, key_id)
    status, body = 200, {}
    if not user or key["secret"] != secret or key["status"] != "Active":
        status, body = 403, {"Error": {"Code": "InvalidClientTokenId",
                                       "Message": "The security token included in the request is invalid."}}
    else:
        event["userIdentity"] = {"type": "IAMUser", "userName": user["userName"], "accessKeyId": key_id,
                                 "arn": f"arn:lab:iam::user{user['path']}{user['userName']}"}
        resource = "*"
        if action in ("iam:UpdateAccessKey", "iam:ListAccessKeys"):
            target, _ = (None, None)
            for u in data["users"]:
                if u["userName"] == params.get("UserName"):
                    target = u
            resource = f"user{target['path']}{target['userName']}" if target else "user/unknown"
        if action == "sts:GetCallerIdentity":
            body = {"UserId": key_id, "Arn": event["userIdentity"]["arn"]}
        elif not allowed(user, action, resource):
            status, body = 403, {"Error": {"Code": "AccessDenied",
                                           "Message": f"User {event['userIdentity']['arn']} is not authorized to perform {action} on resource {resource}"}}
        elif action == "iam:ListUsers":
            body = {"Users": [{"UserName": u["userName"], "Path": u["path"]} for u in data["users"]]}
        elif action == "iam:ListAccessKeys":
            body = {"AccessKeyMetadata": [{"AccessKeyId": k["accessKeyId"], "Status": k["status"]}
                                          for u in data["users"] if u["userName"] == params.get("UserName")
                                          for k in u["keys"]]}
        elif action == "iam:UpdateAccessKey":
            ok = False
            for u in data["users"]:
                for k in u["keys"]:
                    if u["userName"] == params.get("UserName") and k["accessKeyId"] == params.get("AccessKeyId"):
                        k["status"] = params.get("Status", "Inactive")
                        ok = True
            if ok:
                save_json(IAM_FILE, data)
                body = {"Result": "Updated"}
            else:
                status, body = 404, {"Error": {"Code": "NoSuchEntity", "Message": "Key not found"}}
        elif action in INVENTORY:
            body = INVENTORY[action]
        else:
            status, body = 400, {"Error": {"Code": "InvalidAction", "Message": action}}
    if status != 200:
        event["errorCode"] = body["Error"]["Code"]
        event["errorMessage"] = body["Error"]["Message"]
    append_jsonl(AUDIT_LOG, event)
    return status, body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body, ctype="application/json"):
        raw = body if isinstance(body, bytes) else json.dumps(body, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        if self.path != "/api":
            return self.send(404, {"Error": "not found"})
        length = int(self.headers.get("Content-Length", 0))
        try:
            req = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            return self.send(400, {"Error": "bad json"})
        status, body = call(req.get("Action", ""), req.get("Params", {}),
                            self.headers.get("X-Access-Key-Id", ""), self.headers.get("X-Secret-Access-Key", ""),
                            self.client_address[0], self.headers.get("User-Agent", "unknown"))
        self.send(status, body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/console"):
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            return self.send(200, console.render(q).encode(), "text/html; charset=utf-8")
        if u.path == "/health":
            return self.send(200, {"ok": True})
        self.send(404, {"Error": "not found"})


def main():
    iam()
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    con = ThreadingHTTPServer(("0.0.0.0", 8081), Handler)
    import threading
    threading.Thread(target=con.serve_forever, daemon=True).start()
    print("cloudapi: API on :8000, console on :8081", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
