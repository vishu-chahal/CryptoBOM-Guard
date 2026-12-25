import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGES = Path(__file__).parent / "images"

JUNK = b"\x00\x01\x02\x03" * 16
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8

# fake programs: an ELF header followed by the crypto bytes we want the scanner to find
LEGACY_TOOL = ELF + JUNK + bytes.fromhex("78a46ad756b7c7e8") + JUNK + b"EVP_md5\x00MD5_Init\x00"
OLD_SSL = (ELF + JUNK + bytes.fromhex("5a8279996ed9eba1") + JUNK
           + bytes.fromhex("06092a864886f70d010101") + JUNK + b"DES_ecb_encrypt\x00RC4_set_key\x00")
SERVICE = ELF + JUNK + bytes.fromhex("637c777bf26b6fc5") + JUNK + b"EVP_aes_256_gcm\x00"

# one dict per image layer: path inside the layer -> file content
LAYERS = [
    {
        "bin/legacy_tool": LEGACY_TOOL,
        "etc/os-release": b"NAME=demo\n# md5 sha1 des are only mentioned here, not used\n",
    },
    {"usr/lib/libold_ssl.so": OLD_SSL},
    {
        "app/service": SERVICE,
        "app/notes.txt": b"EVP_md5 is deprecated, we use SHA-256 now\n",
    },
]

# (path inside the image, algorithm, risk)
EXPECTED = [
    ("bin/legacy_tool", "MD5", "HIGH"),
    ("usr/lib/libold_ssl.so", "SHA-1", "HIGH"),
    ("usr/lib/libold_ssl.so", "RSA", "MEDIUM"),
    ("usr/lib/libold_ssl.so", "DES", "HIGH"),
    ("usr/lib/libold_ssl.so", "RC4", "HIGH"),
    ("app/service", "AES", "LOW"),
]
# files that must NOT be flagged (None = no algorithm at all)
FORBIDDEN = [
    ("app/service", "MD5"), ("app/service", "SHA-1"), ("app/service", "DES"), ("app/service", "RC4"),
    ("app/notes.txt", None),
    ("etc/os-release", None),
]


def add_file(tar, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = 0
    info.mode = 0o755
    tar.addfile(info, io.BytesIO(data))


def make_layer(files):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, data in files.items():
            add_file(tar, name, data)
    return buffer.getvalue()


def write_docker_style(path):
    """Like `docker save`: manifest.json plus one <id>/layer.tar per layer."""
    layer_names = []
    with tarfile.open(path, "w") as tar:
        for number, files in enumerate(LAYERS, start=1):
            name = f"layer{number}/layer.tar"
            layer_names.append(name)
            add_file(tar, name, make_layer(files))
        manifest = [{"Config": "config.json", "RepoTags": ["demo:latest"], "Layers": layer_names}]
        add_file(tar, "manifest.json", json.dumps(manifest).encode())
        add_file(tar, "config.json", json.dumps({"architecture": "amd64", "os": "linux"}).encode())


def write_oci_style(path):
    """Like an OCI image layout: blobs/sha256/<digest>, layers compressed with gzip."""
    digests = []
    with tarfile.open(path, "w") as tar:
        for files in LAYERS:
            blob = gzip.compress(make_layer(files))
            digest = hashlib.sha256(blob).hexdigest()
            digests.append(digest)
            add_file(tar, f"blobs/sha256/{digest}", blob)
        add_file(tar, "oci-layout", b'{"imageLayoutVersion": "1.0.0"}')
        index = {"schemaVersion": 2, "manifests": [{"digest": "sha256:" + d} for d in digests]}
        add_file(tar, "index.json", json.dumps(index).encode())


def norm(text):
    return str(text).replace("\\", "/")


def has(findings, suffix, algo=None, risk=None):
    for f in findings:
        if not norm(f["file"]).endswith(suffix):
            continue
        if algo is not None and f["algorithm"] != algo:
            continue
        if risk is not None and f["risk"] != risk:
            continue
        return True
    return False


def scanner_path():
    name = "binary-scanner-rs.exe" if os.name == "nt" else "binary-scanner-rs"
    return ROOT / "binary-scanner-rs" / "target" / "release" / name


if __name__ == "__main__":
    exe = scanner_path()
    if not exe.exists():
        print(f"Rust scanner not found at {exe}")
        print("Build it first: cd binary-scanner-rs, then cargo build --release")
        sys.exit(1)

    IMAGES.mkdir(exist_ok=True)
    images = {
        "docker-style (layer.tar)": IMAGES / "demo_image.tar",
        "OCI-style (gzip blobs)": IMAGES / "demo_image_oci.tar",
    }
    write_docker_style(images["docker-style (layer.tar)"])
    write_oci_style(images["OCI-style (gzip blobs)"])

    ok = total = false_positives = 0
    for label, image in images.items():
        subprocess.run([str(exe), str(image)], cwd=ROOT, capture_output=True, text=True, check=True)
        findings = json.loads((ROOT / "binary_findings_rust.json").read_text(encoding="utf-8"))

        print(f"IMAGE: {label}")
        for suffix, algo, risk in EXPECTED:
            total += 1
            if has(findings, suffix, algo, risk):
                status = "OK"
                ok += 1
            elif has(findings, suffix, algo):
                status = "WRONG RISK"
            else:
                status = "MISSED"
            print(f"  [{status:<10}] {suffix:<24} {algo:<8} expected {risk}")
        for suffix, algo in FORBIDDEN:
            if has(findings, suffix, algo):
                false_positives += 1
                print(f"  [FALSE POSITIVE] {suffix} flagged {algo or 'something'}")
        print()

    print(f"Detection: {ok}/{total} = {100 * ok / total:.0f}%")
    print(f"False positives: {false_positives}")