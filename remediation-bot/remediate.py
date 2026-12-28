"""Auto-Remediation Bot: upgrades nginx TLS settings and can open a pull request.

Dry run:  python remediate.py path/to/nginx.conf
Open PR:  python remediate.py path/to/nginx.conf --open-pr --repo owner/name --base branch
The token is read from the GITHUB_TOKEN environment variable.
"""
import argparse
import base64
import difflib
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

PROTOCOLS = "ssl_protocols TLSv1.2 TLSv1.3;"
# Hybrid post-quantum group first, classical groups as fallback for old clients
CURVES = "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;"

# Anchored to the start of a line, so commented-out directives are ignored
PROTOCOL_RE = re.compile(r"^([ \t]*)ssl_protocols[ \t]+[^;#\n]+;", re.M)
CURVE_RE = re.compile(r"^([ \t]*)ssl_ecdh_curve[ \t]+[^;#\n]+;", re.M)


def remediate(text):
    """Return the upgraded config. Files without ssl_protocols are left unchanged."""
    if not PROTOCOL_RE.search(text):
        return text
    text = PROTOCOL_RE.sub(lambda m: m.group(1) + PROTOCOLS, text)
    if CURVE_RE.search(text):
        return CURVE_RE.sub(lambda m: m.group(1) + CURVES, text)
    return PROTOCOL_RE.sub(lambda m: m.group(0) + "\n" + m.group(1) + CURVES, text)


def make_diff(old, new, name):
    return "".join(difflib.unified_diff(
        old.splitlines(keepends=True), new.splitlines(keepends=True),
        fromfile=f"a/{name}", tofile=f"b/{name}"))


def github(method, url, token, body=None):
    request = urllib.request.Request(
        f"https://api.github.com{url}",
        data=json.dumps(body).encode() if body else None,
        method=method,
        headers={"Authorization": f"Bearer {token}",
                 "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request) as response:
        return json.load(response)


def open_pull_request(repo, base, file_path, token):
    """Create a new branch, commit the fixed file there and open a PR into base."""
    current = github("GET", f"/repos/{repo}/contents/{file_path}?ref={base}", token)
    old = base64.b64decode(current["content"]).decode()
    new = remediate(old)
    if new == old:
        return None

    head = f"remediation/pqc-tls-{int(time.time())}"
    sha = github("GET", f"/repos/{repo}/git/ref/heads/{base}", token)["object"]["sha"]
    github("POST", f"/repos/{repo}/git/refs", token,
           {"ref": f"refs/heads/{head}", "sha": sha})
    github("PUT", f"/repos/{repo}/contents/{file_path}", token, {
        "message": f"Enable hybrid post-quantum key exchange in {file_path}",
        "content": base64.b64encode(new.encode()).decode(),
        "sha": current["sha"],
        "branch": head})
    pull = github("POST", f"/repos/{repo}/pulls", token, {
        "title": "Enable hybrid X25519+ML-KEM-768 TLS key exchange",
        "head": head,
        "base": base,
        "body": "Removes TLS 1.0/1.1 and prefers X25519MLKEM768. "
                "The hybrid group needs TLS 1.3 and OpenSSL 3.5 or newer. "
                "Please test before merging."})
    return pull["html_url"]


def main():
    parser = argparse.ArgumentParser(description="Fix weak TLS settings in nginx configs")
    parser.add_argument("config", help="path to the nginx config, relative to the repo root")
    parser.add_argument("--open-pr", action="store_true")
    parser.add_argument("--repo", help="owner/name")
    parser.add_argument("--base", default="main")
    args = parser.parse_args()

    if args.open_pr:
        token = os.environ.get("GITHUB_TOKEN")
        if not token or not args.repo:
            sys.exit("--open-pr needs --repo and the GITHUB_TOKEN environment variable")
        url = open_pull_request(args.repo, args.base, args.config.replace("\\", "/"), token)
        print(f"Pull request opened: {url}" if url else "Nothing to fix")
        return

    old = Path(args.config).read_text(encoding="utf-8")
    diff = make_diff(old, remediate(old), args.config)
    print(diff if diff else "Nothing to fix")


if __name__ == "__main__":
    main()
