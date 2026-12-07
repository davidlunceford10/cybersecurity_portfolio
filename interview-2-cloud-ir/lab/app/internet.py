"""'The internet', including a malicious command-and-control (C2) server.

Every request is recorded in logs/dns-flow.jsonl with who connected and to which domain.
That log is the lab's version of DNS logs / VPC flow logs, which is what GuardDuty reads.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from common import FLOW_LOG, append_jsonl, now

THREAT_INTEL = {"update-check.evil-c2.example"}   # known-bad domains (threat intelligence feed)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        domain = (self.headers.get("Host") or "").split(":")[0]
        append_jsonl(FLOW_LOG, {"time": now(), "src": self.client_address[0], "domain": domain,
                                "path": self.path, "malicious": domain in THREAT_INTEL})
        body = b'{"cmd":"sleep"}' if domain in THREAT_INTEL else b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("internet: listening on :80", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
