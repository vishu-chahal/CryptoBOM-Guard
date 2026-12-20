import json
import re
import sys
from pathlib import Path

EXTENSIONS = {".py", ".java", ".go", ".cpp", ".c", ".js"}

# algorithm -> (regex, base risk, reason)
RULES = {
    "MD5":   (r"md5",                   "HIGH",   "Broken hash, collisions are easy"),
    "SHA-1": (r"sha-?1\b",              "HIGH",   "Deprecated hash, collision attacks exist"),
    "DES":   (r"\bdes\b|desede",        "HIGH",   "Short key, can be brute-forced"),
    "RC4":   (r"\brc4\b|arc4",          "HIGH",   "Broken stream cipher"),
    "RSA":   (r"\brsa\b",               "MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
    "ECC":   (r"\becc\b|ecdsa|ecdh",    "MEDIUM", "Quantum-vulnerable (Shor's algorithm)"),
    "AES":   (r"\baes\b",               "LOW",    "Safe if key is 256-bit"),
}

KEY_SIZE = re.compile(r"(?:generate\(|key_?size\s*=\s*|initialize\()\s*(\d{3,4})", re.I)


def scan_file(path):
    findings = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    for line_no, line in enumerate(text.splitlines(), start=1):
        for algo, (pattern, risk, reason) in RULES.items():
            if re.search(pattern, line, re.I):
                size = KEY_SIZE.search(line)
                key_size = int(size.group(1)) if size else None
                if algo == "RSA" and key_size and key_size < 2048:
                    risk = "HIGH"
                    reason = f"RSA-{key_size} is too short, also quantum-vulnerable"
                findings.append({
                    "file": str(path),
                    "line": line_no,
                    "algorithm": algo,
                    "key_size": key_size,
                    "risk": risk,
                    "reason": reason,
                })
    return findings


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