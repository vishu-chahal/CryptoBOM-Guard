import base64
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
FOLDER = Path(__file__).parent / "remediation"
TOKEN = "test-token"

# ---------------------------------------------------------------- the demo services
CONFIGS = {
    "modern-rsa/nginx.conf": """server {
    listen 443 ssl;
    server_name modern-rsa.example.com;

    ssl_certificate     /etc/nginx/certs/modern-rsa.crt;
    ssl_certificate_key /etc/nginx/certs/modern-rsa.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;

    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
""",
    "legacy-rsa1024/nginx.conf": """server {
    listen 443 ssl;
    server_name legacy.example.com;

    ssl_certificate     /etc/nginx/certs/legacy.crt;
    ssl_certificate_key /etc/nginx/certs/legacy.key;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    ssl_ciphers ALL:!aNULL;

    location / {
        proxy_pass http://127.0.0.1:9090;
    }
}
""",
    "modern-ecc/nginx.conf": """server {
    listen 443 ssl;
    server_name modern-ecc.example.com;

    ssl_certificate     /etc/nginx/certs/modern-ecc.crt;
    ssl_certificate_key /etc/nginx/certs/modern-ecc.key;
    ssl_protocols TLSv1.2;

    location / {
        proxy_pass http://127.0.0.1:7070;
    }
}
""",
    "hybrid-ready/nginx.conf": """server {
    listen 443 ssl;
    server_name hybrid.example.com;

    ssl_certificate     /etc/nginx/certs/hybrid.crt;
    ssl_certificate_key /etc/nginx/certs/hybrid.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
}
""",
}

SERVICES = [
    {"asset": "TLS endpoint modern-rsa", "path": "modern-rsa/nginx.conf"},
    {"asset": "TLS endpoint legacy-rsa1024", "path": "legacy-rsa1024/nginx.conf"},
    {"asset": "TLS endpoint modern-ecc", "path": "modern-ecc/nginx.conf"},
    {"asset": "TLS endpoint pqc.example", "path": "hybrid-ready/nginx.conf"},
    {"asset": "TLS endpoint hybrid-ready", "path": "hybrid-ready/nginx.conf"},
]


def finding(algorithm, cls, score, recommendation):
    return {"file": "tls://x", "algorithm": algorithm, "class": cls, "score": score,
            "recommendation": recommendation}


QUANTUM = "quantum-vulnerable (Harvest Now, Decrypt Later)"
BROKEN = "broken today"
HYBRID = "Migrate to hybrid X25519MLKEM768 (ML-KEM-768) key exchange"

REPORT = {
    "assets": [
        {"asset": "TLS endpoint legacy-rsa1024", "tier": 0, "retention_years": 10, "score": 100.0,
         "rating": "CRITICAL", "findings": [
             finding("RSA", BROKEN, 100.0, "Replace the short RSA key"),
             finding("RSA", QUANTUM, 90.0, HYBRID)]},
        {"asset": "TLS endpoint modern-rsa", "tier": 0, "retention_years": 10, "score": 78.0,
         "rating": "CRITICAL", "findings": [finding("ECDH", QUANTUM, 78.0, HYBRID)]},
        {"asset": "TLS endpoint hybrid-ready", "tier": 1, "retention_years": 5, "score": 60.0,
         "rating": "HIGH", "findings": [finding("ECDH", QUANTUM, 60.0, HYBRID)]},
        {"asset": "TLS endpoint modern-ecc", "tier": 1, "retention_years": 5, "score": 36.0,
         "rating": "MEDIUM", "findings": [finding("ECDH", QUANTUM, 36.0, HYBRID)]},
        {"asset": "TLS endpoint pqc.example", "tier": 0, "retention_years": 10, "score": 5.0,
         "rating": "LOW", "findings": [finding("X25519MLKEM768", "quantum-safe", 5.0, "No action needed")]},
    ]
}


def write_demo_files():
    for path, text in CONFIGS.items():
        target = FOLDER / "demo-repo" / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (FOLDER / "services.json").write_text(json.dumps(SERVICES, indent=2), encoding="utf-8")
    (FOLDER / "sample_report.json").write_text(json.dumps(REPORT, indent=2), encoding="utf-8")


# ---------------------------------------------------------------- a fake GitHub
class FakeGitHub:
    def __init__(self):
        self.branches = []
        self.writes = []
        self.pulls = []
        self.unauthorised = 0


STATE = FakeGitHub()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorised(self):
        if self.headers.get("Authorization") != f"Bearer {TOKEN}":
            STATE.unauthorised += 1
            self.reply(401, {"message": "Bad credentials"})
            return False
        return True

    def body(self):
        length = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(length) or b"{}")

    def do_GET(self):
        if not self.authorised():
            return
        path = urlparse(self.path).path
        if path == "/repos/owner/demo/git/ref/heads/main":
            return self.reply(200, {"object": {"sha": "base-sha"}})
        prefix = "/repos/owner/demo/contents/"
        if path.startswith(prefix):
            name = path[len(prefix):]
            if name in CONFIGS:
                encoded = base64.encodebytes(CONFIGS[name].encode()).decode()
                return self.reply(200, {"sha": "sha-" + name, "content": encoded})
        self.reply(404, {"message": "Not Found"})

    def do_POST(self):
        if not self.authorised():
            return
        data = self.body()
        if self.path == "/repos/owner/demo/git/refs":
            STATE.branches.append(data["ref"])
            return self.reply(201, {"ref": data["ref"]})
        if self.path == "/repos/owner/demo/pulls":
            STATE.pulls.append(data)
            return self.reply(201, {"html_url": f"http://mock.local/pull/{len(STATE.pulls)}"})
        self.reply(404, {"message": "Not Found"})

    def do_PUT(self):
        if not self.authorised():
            return
        prefix = "/repos/owner/demo/contents/"
        if self.path.startswith(prefix):
            data = self.body()
            STATE.writes.append({"path": self.path[len(prefix):], "branch": data["branch"],
                                 "content": base64.b64decode(data["content"]).decode()})
            return self.reply(200, {"content": {}})
        self.reply(404, {"message": "Not Found"})


def scanner_path():
    name = "remediation-bot.exe" if os.name == "nt" else "remediation-bot"
    return ROOT / "remediation-bot" / name


def run_bot(exe, port, token):
    environment = dict(os.environ, GITHUB_TOKEN=token)
    return subprocess.run(
        [str(exe), "-report", str(FOLDER / "sample_report.json"), "-services", str(FOLDER / "services.json"),
         "-repo", "owner/demo", "-api", f"http://127.0.0.1:{port}"],
        capture_output=True, text=True, env=environment, cwd=ROOT)


if __name__ == "__main__":
    exe = scanner_path()
    if not exe.exists():
        print(f"Remediation bot not found at {exe}")
        print("Build it first: cd remediation-bot, then go build -o remediation-bot.exe .")
        sys.exit(1)

    write_demo_files()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    good = run_bot(exe, port, TOKEN)
    output = good.stdout + good.stderr
    writes = {w["path"]: w for w in STATE.writes}

    checks = []

    def check(name, condition):
        checks.append((name, bool(condition)))

    check("bot finished without errors", good.returncode == 0)
    check("3 risky services got a branch", len(STATE.branches) == 3)
    check("3 pull requests were opened", len(STATE.pulls) == 3)
    check("nothing was written to the base branch", all(w["branch"] != "main" for w in STATE.writes))
    check("every branch name starts with cryptobom/pqc-hybrid-",
          all(b.startswith("refs/heads/cryptobom/pqc-hybrid-") for b in STATE.branches))
    for path in ("modern-rsa/nginx.conf", "legacy-rsa1024/nginx.conf", "modern-ecc/nginx.conf"):
        text = writes.get(path, {}).get("content", "")
        check(f"{path}: hybrid group first", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;" in text)
        check(f"{path}: TLS 1.2 and 1.3 only", "ssl_protocols TLSv1.2 TLSv1.3;" in text and "TLSv1.1" not in text)
        check(f"{path}: modern AEAD ciphers", "CHACHA20-POLY1305" in text and "ALL:!aNULL" not in text)
    check("the rest of the file is untouched",
          "proxy_pass http://127.0.0.1:9090;" in writes.get("legacy-rsa1024/nginx.conf", {}).get("content", ""))
    titles = " | ".join(p["title"] for p in STATE.pulls)
    check("pull request titles name the asset", all(a in titles for a in ("modern-rsa", "legacy-rsa1024", "modern-ecc")))
    bodies = " ".join(p["body"] for p in STATE.pulls)
    check("pull requests warn about OpenSSL 3.5 and nginx -t", "OpenSSL 3.5" in bodies and "nginx -t" in bodies)
    check("pull requests show the risk score", "100.0 / 100" in bodies and "78.0 / 100" in bodies)
    check("low-score service was skipped", "SKIP  TLS endpoint pqc.example: risk score 5.0" in output)
    check("already-hybrid service was skipped", "SKIP  TLS endpoint hybrid-ready" in output
          and "already has the hybrid settings" in output)
    check("the token is never printed", TOKEN not in output)

    before = len(STATE.pulls)
    bad = run_bot(exe, port, "wrong-token")
    check("a wrong token opens nothing and fails", bad.returncode != 0 and len(STATE.pulls) == before)

    server.shutdown()

    passed = sum(1 for _, ok in checks if ok)
    for name, ok in checks:
        print(f"  [{'OK' if ok else 'FAILED':<6}] {name}")
    print(f"\nChecks: {passed}/{len(checks)} = {100 * passed // len(checks)}%")
    print(f"Demo files written to {FOLDER}")