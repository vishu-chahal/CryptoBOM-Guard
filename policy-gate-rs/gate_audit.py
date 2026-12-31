"""End-to-end test: builds a throwaway git repo and checks what the gate blocks."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT = ".exe" if os.name == "nt" else ""
GATE = ROOT / "policy-gate-rs" / "target" / "release" / f"policy-gate-rs{EXT}"
SCANNER = ROOT / "ast-scanner-rs" / "target" / "release" / f"ast-scanner-rs{EXT}"

OLD = "import hashlib\n\nOLD = hashlib.md5(b'old').hexdigest()\n"

# name, file, new content, expected exit code, extra gate arguments
CASES = [
    ("MD5 in Python is blocked", "a.py", "import hashlib\nx = hashlib.md5(b'1')\n", 1, []),
    ("SHA-1 in Java is blocked", "A.java",
     'class A { void f() throws Exception { MessageDigest.getInstance("SHA-1"); } }\n', 1, []),
    ("MD5 in JavaScript is blocked", "a.js",
     'const c = require("crypto");\nc.createHash("md5");\n', 1, []),
    ("SHA-256 passes", "b.py", "import hashlib\nx = hashlib.sha256(b'1')\n", 0, []),
    ("MD5 only in a comment passes", "c.py", "# hashlib.md5(x) was removed\nx = 1\n", 0, []),
    ("old MD5 left untouched passes", "old.py", OLD + "y = 2\n", 0, []),
    ("excluded test folder passes", "fixtures/d.py",
     "import hashlib\nx = hashlib.md5(b'1')\n", 0, ["--exclude", "fixtures/"]),
]


def git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


if __name__ == "__main__":
    for program in (GATE, SCANNER):
        if not program.exists():
            sys.exit(f"Build this first: {program}")
    passed = 0
    for name, path, content, expected, extra in CASES:
        with tempfile.TemporaryDirectory() as repo:
            git(repo, "init", "-q")
            (Path(repo) / "old.py").write_text(OLD, encoding="utf-8")
            git(repo, "add", ".")
            git(repo, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base")
            target = Path(repo) / path
            target.parent.mkdir(exist_ok=True)
            target.write_text(content, encoding="utf-8")
            git(repo, "add", ".")
            result = subprocess.run([str(GATE), "--staged", "--scanner", str(SCANNER), *extra],
                                    cwd=repo, capture_output=True, text=True)
            ok = result.returncode == expected
            passed += ok
            print(f"  [{'OK' if ok else 'FAILED':<6}] {name}")
            if not ok:
                print(result.stdout + result.stderr)
    print(f"\nChecks: {passed}/{len(CASES)}")
    sys.exit(0 if passed == len(CASES) else 1)
