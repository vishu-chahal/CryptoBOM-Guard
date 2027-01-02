"""Checks that the Go fingerprinter reports every certificate of a chain."""
import datetime
import json
import ssl
import subprocess
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import pcap_audit as base

PEM = serialization.Encoding.PEM


def certificate(name, key, issuer_name, issuer_key, is_ca):
    def subject(text):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (x509.CertificateBuilder()
            .subject_name(subject(name)).issuer_name(subject(issuer_name))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256()))


if __name__ == "__main__":
    root_key = rsa.generate_private_key(65537, 2048)
    mid_key = rsa.generate_private_key(65537, 1024)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    chain = [
        certificate("chain-leaf", leaf_key, "weak-intermediate", mid_key, False),
        certificate("weak-intermediate", mid_key, "demo-root", root_key, True),
        certificate("demo-root", root_key, "demo-root", root_key, True),
    ]
    with tempfile.TemporaryDirectory() as folder:
        cert_file, key_file = Path(folder, "chain.pem"), Path(folder, "leaf.key")
        cert_file.write_bytes(b"".join(c.public_bytes(PEM) for c in chain))
        key_file.write_bytes(leaf_key.private_bytes(
            PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.maximum_version = ssl.TLSVersion.TLSv1_2
        server.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:@SECLEVEL=0")
        server.load_cert_chain(str(cert_file), str(key_file))
        flights = base.run_handshake(server, base.client_context(), "chain.example")
        capture = Path(folder, "chain.pcap")
        base.write_pcap(capture, base.packets_for_flow(flights, 50100, 9450))
        subprocess.run([str(base.scanner_path().resolve()), str(capture)], cwd=folder,
                       check=True, capture_output=True)
        findings = json.loads(Path(folder, "tls_findings_go.json").read_text(encoding="utf-8"))

    certs = {f["subject"]: f for f in findings if "subject" in f}
    expected = [("CN=chain-leaf", 0, "MEDIUM"), ("CN=weak-intermediate", 1, "HIGH"), ("CN=demo-root", 2, "MEDIUM")]
    ok = 0
    for name, position, risk in expected:
        found = certs.get(name, {})
        good = found.get("chain_position", 0) == position and found.get("risk") == risk
        ok += good
        print(f"  [{'OK' if good else 'FAILED':<6}] position {position}  {name}  expected {risk}")
    print(f"\nChain checks: {ok}/{len(expected)}")
    raise SystemExit(0 if ok == len(expected) else 1)
