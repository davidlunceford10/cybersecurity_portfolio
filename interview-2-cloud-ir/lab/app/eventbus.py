"""Event bus (stands in for Amazon EventBridge / Google Eventarc).

Services POST events to :9000/events. Each RULE has a PATTERN; when an event matches, the
bus invokes the rule's TARGET, which here is the responder (the "Lambda function").
The bus also refreshes data/assets.json every few seconds for the web console.
"""
import json, os, subprocess, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import responder
from common import DATA, EVIDENCE, now, save_json

RULES = [
    {"name": "ir-demo-findings-to-responder",
     "pattern": {"source": ["ir.detector", "ir.demo", "ir.analyst"], "detail-type": ["Finding"]},
     "target": responder.handler},
]


def matches(pattern, event):
    return all(event.get(field) in allowed for field, allowed in pattern.items())


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        if self.path != "/events":
            self.send_response(404)
            self.end_headers()
            return
        event = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        hit = [r for r in RULES if matches(r["pattern"], event)]
        for rule in hit:
            # Asynchronous invoke, like EventBridge -> Lambda: the bus answers at once and the
            # target runs in the background.
            print(f"eventbus: rule {rule['name']} matched -> invoking target", flush=True)
            threading.Thread(target=rule["target"], args=(event,), daemon=True).start()
        body = json.dumps({"matchedRules": [r["name"] for r in hit]}).encode()
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def refresh_assets():
    while True:
        try:
            out = subprocess.run(["docker", "ps", "-a", "--filter", "label=ir-demo.project=ir-demo",
                                  "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split()
            items = []
            for name in out:
                info = json.loads(subprocess.run(["docker", "inspect", name], capture_output=True,
                                                 text=True).stdout)[0]
                nets = info["NetworkSettings"]["Networks"]
                hold = any(os.path.exists(os.path.join(EVIDENCE, c, "LEGAL_HOLD")) and name in c
                           for c in (os.listdir(EVIDENCE) if os.path.isdir(EVIDENCE) else []))
                items.append({"name": name, "state": info["State"]["Status"], "networks": sorted(nets),
                              "ip": ", ".join(n["IPAddress"] for n in nets.values() if n.get("IPAddress")),
                              "role": info["Config"]["Labels"].get("ir-demo.role"), "hold": hold})
            items.sort(key=lambda x: (x["role"] != "workload", x["name"]))
            save_json(os.path.join(DATA, "assets.json"), {"updated": now(), "containers": items})
        except Exception as e:
            print(f"eventbus: asset refresh failed: {e}", flush=True)
        time.sleep(3)


if __name__ == "__main__":
    responder.ensure_quarantine_network()
    threading.Thread(target=refresh_assets, daemon=True).start()
    print("eventbus: listening on :9000/events", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
