import ast
import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".py", ".java", ".go", ".cpp", ".c", ".js"}

# algorithm -> (risk, reason)
ALGO_INFO = {
    "MD5":     ("HIGH",   "Broken hash, collisions are easy"),
    "SHA-1":   ("HIGH",   "Deprecated hash, collision attacks exist"),
    "DES":     ("HIGH",   "Short key, can be brute-forced"),
    "RC4":     ("HIGH",   "Broken stream cipher"),
    "RSA":     ("MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
    "ECC":     ("MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
    "AES":     ("LOW",    "Safe if key is 256-bit"),
    "SHA-256": ("LOW",    "Safe for hashing today"),
}

# Regex rules, used for Java / Go / C++ / JS files
REGEX_RULES = {
    "MD5":   r"md5",
    "SHA-1": r"sha-?1\b",
    "DES":   r"\bdes\b|desede",
    "RC4":   r"\brc4\b|arc4",
    "RSA":   r"\brsa\b",
    "ECC":   r"\becc\b|ecdsa|ecdh",
    "AES":   r"\baes\b",
}

# AST rules, used for Python files: function call -> algorithm
PY_CALLS = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "hashlib.sha256": "SHA-256",
    "DES.new": "DES",
    "DES3.new": "DES",
    "ARC4.new": "RC4",
    "AES.new": "AES",
    "RSA.generate": "RSA",
    "ECC.generate": "ECC",
}

# for hashlib.new("md5") style calls
HASH_NAMES = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}

KEY_SIZE = re.compile(r"(?:generate\(|key_?size\s*=\s*|initialize\()\s*(\d{3,4})", re.I)


def make_finding(path, line, algo, key_size=None):
    risk, reason = ALGO_INFO[algo]
    if algo == "RSA" and key_size and key_size < 2048:
        risk = "HIGH"
        reason = f"RSA-{key_size} is too short, also quantum-vulnerable"
    return {
        "file": str(path),
        "line": line,
        "algorithm": algo,
        "key_size": key_size,
        "risk": risk,
        "reason": reason,
    }


def dotted_name(node):
    """Turn hashlib.md5 (an AST node) into the string 'hashlib.md5'."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def scan_python(path, text):
    tree = ast.parse(text)
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted_name(node.func)
        if name is None:
            continue

        algo = PY_CALLS.get(name)
        if name == "hashlib.new" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                algo = HASH_NAMES.get(first.value.lower())
        if algo is None:
            continue

        key_size = None
        if algo == "RSA" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, int):
                key_size = first.value

        findings.append(make_finding(path, node.lineno, algo, key_size))
    return sorted(findings, key=lambda f: f["line"])


def scan_regex(path, text):
    findings = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for algo, pattern in REGEX_RULES.items():
            if re.search(pattern, line, re.I):
                size = KEY_SIZE.search(line)
                key_size = int(size.group(1)) if size else None
                findings.append(make_finding(path, line_no, algo, key_size))
    return findings


def scan_file(path):
    text = path.read_text(encoding="utf-8", errors="ignore")
    if path.suffix == ".py":
        try:
            return scan_python(path, text)
        except SyntaxError:
            pass  # broken Python file, fall back to regex
    return scan_regex(path, text)


def scan_folder(folder):
    results = []
    for path in Path(folder).rglob("*"):
        if path.is_file() and path.suffix in EXTENSIONS:
            results.extend(scan_file(path))
    return results


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    findings = scan_folder(target)
    Path("findings.json").write_text(json.dumps(findings, indent=2))
    for f in findings:
        print(f"[{f['risk']}] {f['file']}:{f['line']}  {f['algorithm']}  {f['reason']}")
    print(f"\nTotal findings: {len(findings)} (saved to findings.json)")