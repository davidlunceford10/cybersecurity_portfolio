"""Front door / load balancer: the public website on :8080 forwards to the victim on :80.
When the victim is quarantined it is unreachable, so visitors get 502 Bad Gateway."""
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DOWN = b"""<!doctype html><html><body style="font-family:Arial;background:#ffebee;text-align:center;padding-top:80px">
<h1 style="color:#b71c1c">502 Bad Gateway</h1><p>The web server is not reachable.</p></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        try:
            with urllib.request.urlopen("http://ir-demo-victim:80" + self.path, timeout=3) as r:
                body, code = r.read(), r.status
        except Exception:
            body, code = DOWN, 502
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    print("edge: website on :8080 -> ir-demo-victim:80", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
