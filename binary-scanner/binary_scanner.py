import json
import sys
from pathlib import Path

BINARY_EXT = {".bin", ".exe", ".dll", ".so", ".o", ".elf"}

# (evidence name, algorithm, risk, reason, bytes to look for)
SIGNATURES = [
    ("MD5 constants", "MD5", "HIGH", "MD5 round constants found",
     bytes.fromhex("78a46ad756b7c7e8")),
    ("SHA-1 constants (big-endian)", "SHA-1", "HIGH", "SHA-1 round constants found",
     bytes.fromhex("5a8279996ed9eba1")),
    ("SHA-1 constants (little-endian)", "SHA-1", "HIGH", "SHA-1 round constants found",
     bytes.fromhex("9979825aa1ebd96e")),
    ("SHA-256 constants (big-endian)", "SHA-256", "LOW", "SHA-256 round constants found",
     bytes.fromhex("428a2f9871374491")),
    ("SHA-256 constants (little-endian)", "SHA-256", "LOW", "SHA-256 round constants found",
     bytes.fromhex("982f8a4291443771")),
    ("AES S-box", "AES", "LOW", "AES lookup table found",
     bytes.fromhex("637c777bf26b6fc5")),
    ("RSA OID", "RSA", "MEDIUM", "RSA identifier found, quantum-vulnerable",
     bytes.fromhex("06092a864886f70d010101")),
    ("OpenSSL symbol EVP_md5", "MD5", "HIGH", "Calls OpenSSL MD5", b"EVP_md5"),
    ("OpenSSL symbol MD5_Init", "MD5", "HIGH", "Calls OpenSSL MD5", b"MD5_Init"),
    ("OpenSSL symbol EVP_sha1", "SHA-1", "HIGH", "Calls OpenSSL SHA-1", b"EVP_sha1"),
    ("OpenSSL symbol DES_ecb_encrypt", "DES", "HIGH", "Calls OpenSSL DES", b"DES_ecb_encrypt"),
    ("OpenSSL symbol RC4_set_key", "RC4", "HIGH", "Calls OpenSSL RC4", b"RC4_set_key"),
    ("OpenSSL symbol RSA_generate_key", "RSA", "MEDIUM", "Generates RSA keys, quantum-vulnerable", b"RSA_generate_key"),
    ("OpenSSL symbol EVP_aes_256", "AES", "LOW", "Calls OpenSSL AES-256", b"EVP_aes_256"),
]


def scan_file(path):
    data = path.read_bytes()
    findings = []
    for name, algo, risk, reason, pattern in SIGNATURES:
        pos = data.find(pattern)
        if pos != -1:
            findings.append({
                "file": str(path),
                "offset": pos,
                "algorithm": algo,
                "evidence": name,
                "risk": risk,
                "reason": reason,
            })
    return findings


def scan_folder(folder):
    results = []
    for path in sorted(Path(folder).rglob("*")):
        if path.is_file() and path.suffix in BINARY_EXT:
            results.extend(scan_file(path))
    return results


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    findings = scan_folder(target)
    Path("binary_findings.json").write_text(json.dumps(findings, indent=2))
    for f in findings:
        print(f"[{f['risk']}] {f['file']} @0x{f['offset']:x}  {f['algorithm']}  ({f['evidence']})  {f['reason']}")
    print(f"\nTotal findings: {len(findings)} (saved to binary_findings.json)")