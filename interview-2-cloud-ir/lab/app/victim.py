"""The victim web server (stands in for an EC2 instance / Compute Engine VM).

Serves the green ONLINE page on port 80 and, if OpenSSH is installed, runs an SSH
server that accepts KEYS ONLY (passwords are switched off): Nathan's feedback.
"""
import os, socket, subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>IR Demo Web Server</title></head>
<body style="font-family:Arial;background:#e8f5e9;text-align:center;padding-top:80px">
<h1 style="color:#1b5e20">IR Demo Web Server: ONLINE</h1>
<p>Host: {host}</p><p>This page is served by the <b>victim</b> server in David's IR lab.</p></body></html>"""


def start_sshd():
    if not os.path.exists("/usr/sbin/sshd"):
        print("victim: OpenSSH not installed, SSH disabled", flush=True)
        return
    subprocess.run(["ssh-keygen", "-A"], check=False, capture_output=True)
    os.makedirs("/home/analyst/.ssh", exist_ok=True)
    if os.path.exists("/keys/authorized_keys"):
        with open("/keys/authorized_keys") as s, open("/home/analyst/.ssh/authorized_keys", "w") as d:
            d.write(s.read())
    subprocess.run("chown -R analyst:analyst /home/analyst/.ssh && chmod 700 /home/analyst/.ssh && "
                   "chmod 600 /home/analyst/.ssh/authorized_keys", shell=True, check=False)
    with open("/etc/ssh/sshd_config.d/99-hardening.conf" if os.path.isdir("/etc/ssh/sshd_config.d")
              else "/etc/ssh/sshd_config", "a") as f:
        f.write("\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n"
                "PubkeyAuthentication yes\nAllowUsers analyst\n")
    subprocess.Popen(["/usr/sbin/sshd", "-D", "-e"])
    print("victim: sshd started (key-only)", flush=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        raw = PAGE.format(host=socket.gethostname()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


if __name__ == "__main__":
    start_sshd()
    print("victim: web server on :80", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
