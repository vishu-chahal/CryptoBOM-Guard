import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = Path(__file__).parent / "import_samples"

FILES = {}

FILES["app.py"] = '''import os
import json
import hashlib
import ssl
from collections import OrderedDict
from Crypto.Cipher import AES
import cryptography.hazmat.primitives
'''

FILES["App.java"] = '''import java.util.List;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class App {
}
'''

FILES["main.go"] = '''package main

import (
    "fmt"
    "net/http"
    "crypto/sha256"
    "golang.org/x/crypto/bcrypt"
)

func main() {
}
'''

FILES["native.cpp"] = '''#include <iostream>
#include <vector>
#include <openssl/evp.h>
#include "sodium.h"

int main() {
    return 0;
}
'''

FILES["client.js"] = '''const fs = require("fs");
const crypto = require("crypto");
const express = require("express");
import jwt from "jsonwebtoken";
'''

# (file, library as written in the code) that must be reported
EXPECTED = [
    ("app.py", "hashlib"),
    ("app.py", "ssl"),
    ("app.py", "Crypto.Cipher"),
    ("app.py", "cryptography.hazmat.primitives"),
    ("App.java", "java.security.MessageDigest"),
    ("App.java", "javax.crypto.Cipher"),
    ("App.java", "org.bouncycastle.jce.provider.BouncyCastleProvider"),
    ("main.go", "crypto/sha256"),
    ("main.go", "golang.org/x/crypto/bcrypt"),
    ("native.cpp", "openssl/evp.h"),
    ("native.cpp", "sodium.h"),
    ("client.js", "crypto"),
    ("client.js", "jsonwebtoken"),
]
# ordinary libraries that must NOT be reported
FORBIDDEN = [
    ("app.py", "os"), ("app.py", "json"), ("app.py", "collections"),
    ("App.java", "java.util.List"),
    ("main.go", "fmt"), ("main.go", "net/http"),
    ("native.cpp", "iostream"), ("native.cpp", "vector"),
    ("client.js", "fs"), ("client.js", "express"),
]


def norm(text):
    return str(text).replace("\\", "/")


def has(imports, name, library):
    return any(norm(i["file"]).endswith("/" + name) and i["library"] == library for i in imports)


def scanner_path():
    exe = "ast-scanner-rs.exe" if os.name == "nt" else "ast-scanner-rs"
    return ROOT / "ast-scanner-rs" / "target" / "release" / exe


if __name__ == "__main__":
    exe = scanner_path()
    if not exe.exists():
        print(f"Rust scanner not found at {exe}")
        print("Build it first: cd ast-scanner-rs, then cargo build --release")
        sys.exit(1)

    SAMPLES.mkdir(exist_ok=True)
    for name, content in FILES.items():
        (SAMPLES / name).write_text(content, encoding="utf-8")

    subprocess.run([str(exe), str(SAMPLES)], cwd=ROOT, capture_output=True, text=True, check=True)
    imports = json.loads((ROOT / "imports_rust.json").read_text(encoding="utf-8"))

    ok = 0
    print("EXPECTED LIBRARY IMPORTS")
    for name, library in EXPECTED:
        found = has(imports, name, library)
        ok += found
        print(f"  [{'OK' if found else 'MISSED':<6}] {name:<11} {library}")

    print("\nMUST-NOT-REPORT CHECKS")
    false_positives = 0
    for name, library in FORBIDDEN:
        if has(imports, name, library):
            false_positives += 1
            print(f"  [FALSE POSITIVE] {name} reported {library}")
    if false_positives == 0:
        print("  none, no false positives")

    print(f"\nDetection: {ok}/{len(EXPECTED)} = {100 * ok / len(EXPECTED):.0f}%")
    print(f"False positives: {false_positives}")