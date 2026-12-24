import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_WORDS = ("RC4", "DES", "MD5", "NULL", "EXPORT", "ANON")
HASH_NAMES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
}


def make_finding(host, port, algorithm, risk, reason, **extra):
    finding = {
        "file": f"tls://{host}:{port}",
        "algorithm": algorithm,
        "risk": risk,
        "reason": reason,
    }
    finding.update(extra)
    return finding


def cipher_algorithm(name):
    upper = name.upper()
    for word in ("RC4", "DES", "AES", "CHACHA20"):
        if word in upper:
            return "ChaCha20" if word == "CHACHA20" else word
    return name


def handshake(host, port, timeout):
    # We want to inventory every server, including ones with self-signed or
    # expired certificates, so certificate verification is switched off here.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            version = tls.version()
            cipher_name, _, bits = tls.cipher()
            der = tls.getpeercert(binary_form=True)
    return version, cipher_name, bits, der


def certificate_info(der):
    cert = x509.load_der_x509_certificate(der)
    public_key = cert.public_key()

    if isinstance(public_key, rsa.RSAPublicKey):
        key_algo, key_size = "RSA", public_key.key_size
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_algo, key_size = "ECC", public_key.curve.key_size
    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        key_algo, key_size = "ECC", 256
    elif isinstance(public_key, ed448.Ed448PublicKey):
        key_algo, key_size = "ECC", 456
    else:
        key_algo, key_size = type(public_key).__name__, None

    hash_algo = cert.signature_hash_algorithm
    sig_hash = HASH_NAMES.get(hash_algo.name, hash_algo.name.upper()) if hash_algo else None

    expires = getattr(cert, "not_valid_after_utc", None)
    if expires is None:
        expires = cert.not_valid_after.replace(tzinfo=timezone.utc)

    return {
        "key_algo": key_algo,
        "key_size": key_size,
        "sig_hash": sig_hash,
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "expires": expires.date().isoformat(),
        "expired": expires < datetime.now(timezone.utc),
    }


def scan_endpoint(host, port=443, timeout=5):
    version, cipher_name, bits, der = handshake(host, port, timeout)
    cert = certificate_info(der)
    findings = []

    # 1. protocol version
    if version in WEAK_PROTOCOLS:
        findings.append(make_finding(host, port, version, "HIGH", f"Outdated protocol {version}"))
    else:
        findings.append(make_finding(host, port, version, "LOW", f"Negotiated {version}"))

    # 2. cipher suite
    weak = any(word in cipher_name.upper() for word in WEAK_CIPHER_WORDS) or (bits or 0) < 128
    findings.append(make_finding(
        host, port, cipher_algorithm(cipher_name),
        "HIGH" if weak else "LOW",
        f"Cipher suite {cipher_name} ({bits}-bit)",
        cipher_suite=cipher_name, cipher_bits=bits,
    ))

    # 3. certificate public key
    extra = {
        "key_size": cert["key_size"], "subject": cert["subject"],
        "issuer": cert["issuer"], "expires": cert["expires"], "expired": cert["expired"],
    }
    if cert["key_algo"] == "RSA" and cert["key_size"] < 2048:
        findings.append(make_finding(
            host, port, "RSA", "HIGH",
            f"Certificate uses RSA-{cert['key_size']}, too short and quantum-vulnerable", **extra))
    elif cert["key_algo"] in ("RSA", "ECC"):
        findings.append(make_finding(
            host, port, cert["key_algo"], "MEDIUM",
            f"Certificate uses {cert['key_algo']}-{cert['key_size']}, quantum-vulnerable (Shor's algorithm)",
            **extra))
    else:
        findings.append(make_finding(
            host, port, cert["key_algo"], "MEDIUM", "Certificate uses an unrecognised key type", **extra))

    # 4. certificate signature hash
    if cert["sig_hash"]:
        broken = cert["sig_hash"] in ("MD5", "SHA-1")
        findings.append(make_finding(
            host, port, cert["sig_hash"], "HIGH" if broken else "LOW",
            f"Certificate signed with {cert['sig_hash']}"))
    return findings


def parse_target(text):
    if ":" in text:
        host, port = text.rsplit(":", 1)
        return host, int(port)
    return text, 443


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: py tls-fingerprinter/tls_scanner.py host[:port] [host[:port] ...]")
        sys.exit(1)

    all_findings = []
    for target in sys.argv[1:]:
        host, port = parse_target(target)
        try:
            found = scan_endpoint(host, port)
        except (OSError, ssl.SSLError) as error:
            print(f"Could not scan {host}:{port}: {error}")
            continue
        all_findings.extend(found)
        for f in found:
            print(f"[{f['risk']}] {f['file']}  {f['algorithm']}  {f['reason']}")
        cert_finding = next(f for f in found if "subject" in f)
        print(f"        certificate: {cert_finding['subject']}  expires {cert_finding['expires']}\n")

    Path("tls_findings.json").write_text(json.dumps(all_findings, indent=2))
    print(f"Total findings: {len(all_findings)} (saved to tls_findings.json)")