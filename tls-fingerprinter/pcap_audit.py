import datetime
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parent.parent
CAPTURES = Path(__file__).parent / "captures"

# port -> (algorithm, risk) pairs the Go fingerprinter must report for that connection
EXPECTED = {
    9443: [("TLSv1.3", "LOW"), ("AES", "LOW"), ("ECDH", "MEDIUM")],
    9444: [("TLSv1.2", "LOW"), ("AES", "LOW"), ("ECDH", "MEDIUM"), ("ECC", "MEDIUM"), ("SHA-256", "LOW")],
    9445: [("TLSv1.2", "LOW"), ("AES", "LOW"), ("RSA", "HIGH"), ("SHA-256", "LOW")],
    9446: [("TLSv1.3", "LOW"), ("AES", "LOW"), ("X25519MLKEM768", "LOW")],
}
# things that must NOT be reported (TLS 1.3 certificates are encrypted, static RSA has no ECDH, ...)
FORBIDDEN = [
    (9443, "RSA"), (9443, "SHA-256"),
    (9445, "ECDH"),
    (9446, "ECDH"), (9446, "RSA"),
]

CLIENT_IP, SERVER_IP = "10.0.0.5", "10.0.0.9"


# ---------------------------------------------------------------- certificates and handshakes
def make_certificate(key, name):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )


def server_context(folder, key, name, max_version=None, ciphers=None):
    cert = make_certificate(key, name)
    key_file = Path(folder) / f"{name}.key"
    cert_file = Path(folder) / f"{name}.crt"
    key_file.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers:
        context.set_ciphers(ciphers)  # must come before load_cert_chain
    context.load_cert_chain(str(cert_file), str(key_file))
    if max_version:
        context.maximum_version = max_version
    return context


def client_context(ciphers=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if ciphers:
        context.set_ciphers(ciphers)
    return context


def run_handshake(server_ctx, client_ctx, server_name):
    """Do a real TLS handshake in memory and return the bytes sent in each direction, in order."""
    c_in, c_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=server_name)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    flights = []
    client_done = server_done = False
    for _ in range(20):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except ssl.SSLWantReadError:
                pass
        data = c_out.read()
        if data:
            flights.append(("c2s", data))
            s_in.write(data)
        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except ssl.SSLWantReadError:
                pass
        data = s_out.read()
        if data:
            flights.append(("s2c", data))
            c_in.write(data)
        if client_done and server_done:
            break
    if not (client_done and server_done):
        raise RuntimeError("the in-memory TLS handshake did not finish")
    return flights


def u16(n):
    return n.to_bytes(2, "big")


def u24(n):
    return n.to_bytes(3, "big")


def extension(kind, data):
    return u16(kind) + u16(len(data)) + data


def record(kind, payload):
    return bytes([kind]) + b"\x03\x03" + u16(len(payload)) + payload


def hybrid_pqc_handshake(server_name):
    """A hand-built TLS 1.3 ClientHello and ServerHello that use the X25519MLKEM768 group (0x11ec).
    No post-quantum TLS library is needed for this, because only the hello messages are plaintext."""
    name = server_name.encode()
    client_ext = (
        extension(0, u16(len(name) + 3) + b"\x00" + u16(len(name)) + name)
        + extension(43, b"\x02\x03\x04")
        + extension(10, u16(4) + u16(0x11EC) + u16(0x001D))
        + extension(51, u16(4 + 1216) + u16(0x11EC) + u16(1216) + b"\x01" * 1216)
    )
    client_body = (u16(0x0303) + b"\x11" * 32 + b"\x00" + u16(2) + u16(0x1302)
                   + b"\x01\x00" + u16(len(client_ext)) + client_ext)
    client_hello = b"\x01" + u24(len(client_body)) + client_body

    server_ext = extension(43, u16(0x0304)) + extension(51, u16(0x11EC) + u16(1120) + b"\x02" * 1120)
    server_body = (u16(0x0303) + b"\x22" * 32 + b"\x00" + u16(0x1302) + b"\x00"
                   + u16(len(server_ext)) + server_ext)
    server_hello = b"\x02" + u24(len(server_body)) + server_body

    return [
        ("c2s", record(0x16, client_hello)),
        ("s2c", record(0x16, server_hello) + record(0x14, b"\x01") + record(0x17, b"\x00" * 40)),
    ]


# ---------------------------------------------------------------- packets and capture files
def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ethernet_frame(src_port, dst_port, direction, seq, ack, flags, payload):
    src_ip, dst_ip = (CLIENT_IP, SERVER_IP) if direction == "c2s" else (SERVER_IP, CLIENT_IP)
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0x4000, 64, 6, 0,
                         socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return b"\x02" * 6 + b"\x04" * 6 + b"\x08\x00" + header + tcp


def packets_for_flow(flights, client_port, server_port):
    """Fake the TCP layer: a three-way handshake, then the TLS bytes cut into 1400-byte segments."""
    seq = {"c2s": 1000, "s2c": 5000}
    frames = [
        ethernet_frame(client_port, server_port, "c2s", seq["c2s"], 0, 0x02, b""),
        ethernet_frame(server_port, client_port, "s2c", seq["s2c"], seq["c2s"] + 1, 0x12, b""),
        ethernet_frame(client_port, server_port, "c2s", seq["c2s"] + 1, seq["s2c"] + 1, 0x10, b""),
    ]
    seq = {"c2s": 1001, "s2c": 5001}
    for direction, data in flights:
        src, dst = (client_port, server_port) if direction == "c2s" else (server_port, client_port)
        other = "s2c" if direction == "c2s" else "c2s"
        for start in range(0, len(data), 1400):
            chunk = data[start:start + 1400]
            frames.append(ethernet_frame(src, dst, direction, seq[direction], seq[other], 0x18, chunk))
            seq[direction] += len(chunk)
    return frames


def write_pcap(path, frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for number, frame in enumerate(frames):
        out += struct.pack("<IIII", 1_700_000_000, number * 1000, len(frame), len(frame)) + frame
    Path(path).write_bytes(out)


def write_pcapng(path, frames):
    def block(kind, body):
        body += b"\x00" * (-len(body) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535))
    for number, frame in enumerate(frames):
        out += block(6, struct.pack("<IIIII", 0, 0, number * 1000, len(frame), len(frame)) + frame)
    Path(path).write_bytes(out)


def build_captures():
    rsa2048 = rsa.generate_private_key(65537, 2048)
    ecdsa = ec.generate_private_key(ec.SECP256R1())
    rsa1024 = rsa.generate_private_key(65537, 1024)

    with tempfile.TemporaryDirectory() as folder:
        flows = {
            9443: run_handshake(server_context(folder, rsa2048, "modern-rsa"),
                                client_context(), "modern-rsa"),
            9444: run_handshake(
                server_context(folder, ecdsa, "modern-ecc", ssl.TLSVersion.TLSv1_2,
                               "ECDHE-ECDSA-AES128-GCM-SHA256"),
                client_context(), "modern-ecc"),
            9445: run_handshake(
                server_context(folder, rsa1024, "legacy-rsa1024", ssl.TLSVersion.TLSv1_2,
                               "AES128-SHA:@SECLEVEL=0"),
                client_context("AES128-SHA:@SECLEVEL=0"), "legacy-rsa1024"),
            9446: hybrid_pqc_handshake("pqc.example"),
        }

    frames = []
    for number, (server_port, flights) in enumerate(flows.items()):
        frames += packets_for_flow(flights, 50000 + number, server_port)

    CAPTURES.mkdir(exist_ok=True)
    write_pcap(CAPTURES / "demo_tls.pcap", frames)
    write_pcapng(CAPTURES / "demo_tls.pcapng", frames)
    return [CAPTURES / "demo_tls.pcap", CAPTURES / "demo_tls.pcapng"]


# ---------------------------------------------------------------- checking the result
def has(findings, port, algorithm, risk=None):
    for f in findings:
        if not f["file"].endswith(f":{port}"):
            continue
        if f["algorithm"] == algorithm and (risk is None or f["risk"] == risk):
            return True
    return False


def scanner_path():
    name = "tls-fingerprinter-go.exe" if os.name == "nt" else "tls-fingerprinter-go"
    return Path(__file__).parent / "go" / name


if __name__ == "__main__":
    exe = scanner_path()
    if not exe.exists():
        print(f"Go scanner not found at {exe}")
        print("Build it first: cd tls-fingerprinter/go, then go build -o tls-fingerprinter-go.exe .")
        sys.exit(1)

    captures = build_captures()
    ok = total = false_positives = 0
    for capture in captures:
        subprocess.run([str(exe), str(capture)], cwd=ROOT, capture_output=True, text=True, check=True)
        findings = json.loads((ROOT / "tls_findings_go.json").read_text(encoding="utf-8"))

        print(f"CAPTURE: {capture.name}")
        for port, expected in EXPECTED.items():
            for algorithm, risk in expected:
                total += 1
                if has(findings, port, algorithm, risk):
                    status = "OK"
                    ok += 1
                elif has(findings, port, algorithm):
                    status = "WRONG RISK"
                else:
                    status = "MISSED"
                print(f"  [{status:<10}] port {port}  {algorithm:<15} expected {risk}")
        for port, algorithm in FORBIDDEN:
            if has(findings, port, algorithm):
                false_positives += 1
                print(f"  [FALSE POSITIVE] port {port} reported {algorithm}")
        print()

    print(f"Detection: {ok}/{total} = {100 * ok / total:.0f}%")
    print(f"False positives: {false_positives}")