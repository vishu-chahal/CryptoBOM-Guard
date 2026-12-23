import json
from pathlib import Path

root = Path(__file__).parent
services = root / "services"

FILES = {}

FILES["auth-service/login.py"] = r'''import hashlib
from Crypto.PublicKey import RSA


def hash_password(password):
    # legacy hashing, still used for old accounts
    return hashlib.md5(password.encode()).hexdigest()


def make_signing_key():
    return RSA.generate(1024)


def fingerprint(data):
    return hashlib.new("sha1", data).hexdigest()
'''

FILES["auth-service/token_util.py"] = r'''import hashlib

# We migrated away from md5 and DES in 2024.
OLD_NOTE = "md5, sha1 and DES are no longer used here"


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()
'''

FILES["payment-service/PaymentProcessor.java"] = r'''import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class PaymentProcessor {
    public byte[] encryptCard(byte[] card) throws Exception {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        return cipher.doFinal(card);
    }

    public byte[] checksum(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(data);
    }

    public void createMerchantKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
    }
}
'''

FILES["gateway/main.go"] = r'''package main

import (
    "crypto/md5"
    "crypto/rc4"
    "crypto/sha256"
)

func legacyHash(data []byte) [16]byte {
    return md5.Sum(data)
}

func streamCipher(key []byte) {
    c, _ := rc4.NewCipher(key)
    _ = c
}

func modernHash(data []byte) [32]byte {
    return sha256.Sum256(data)
}
'''

FILES["legacy-core/crypto_util.cpp"] = r'''#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

void hash_legacy(const unsigned char *data, size_t len, unsigned char *out) {
    SHA1(data, len, out);
}

const EVP_CIPHER *old_cipher() {
    return EVP_des_ede3_cbc();
}

const EVP_CIPHER *stream_cipher() {
    return EVP_rc4();
}

RSA *make_key() {
    return RSA_generate_key(1024, 65537, NULL, NULL);
}
'''

FILES["web-client/checkout.js"] = r'''const crypto = require("crypto");

function legacyDigest(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

function newKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
  });
}

function encrypt(data, key, iv) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return cipher.update(data);
}
'''

FILES["safe-service/safe_hash.py"] = r'''import hashlib
from Crypto.Cipher import AES


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encrypt(key, nonce, data):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt(data)
'''

for rel, content in FILES.items():
    path = services / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")

P = "mock-repo/services/"
B = "binary-scanner/samples/"

expected = [
    (P + "auth-service/login.py", "MD5", "HIGH"),
    (P + "auth-service/login.py", "RSA", "HIGH"),
    (P + "auth-service/login.py", "SHA-1", "HIGH"),
    (P + "auth-service/token_util.py", "SHA-256", "LOW"),
    (P + "payment-service/PaymentProcessor.java", "DES", "HIGH"),
    (P + "payment-service/PaymentProcessor.java", "SHA-1", "HIGH"),
    (P + "payment-service/PaymentProcessor.java", "RSA", "HIGH"),
    (P + "gateway/main.go", "MD5", "HIGH"),
    (P + "gateway/main.go", "RC4", "HIGH"),
    (P + "legacy-core/crypto_util.cpp", "SHA-1", "HIGH"),
    (P + "legacy-core/crypto_util.cpp", "DES", "HIGH"),
    (P + "legacy-core/crypto_util.cpp", "RC4", "HIGH"),
    (P + "legacy-core/crypto_util.cpp", "RSA", "HIGH"),
    (P + "web-client/checkout.js", "MD5", "HIGH"),
    (P + "web-client/checkout.js", "RSA", "HIGH"),
    (P + "web-client/checkout.js", "AES", "LOW"),
    (P + "safe-service/safe_hash.py", "SHA-256", "LOW"),
    (P + "safe-service/safe_hash.py", "AES", "LOW"),
    (B + "legacy_app.bin", "MD5", "HIGH"),
    (B + "legacy_app.bin", "RSA", "MEDIUM"),
    (B + "modern_app.bin", "AES", "LOW"),
]

forbidden = [
    (P + "auth-service/token_util.py", "MD5"),
    (P + "auth-service/token_util.py", "SHA-1"),
    (P + "auth-service/token_util.py", "DES"),
    (P + "safe-service/safe_hash.py", "MD5"),
    (P + "safe-service/safe_hash.py", "SHA-1"),
    (P + "safe-service/safe_hash.py", "DES"),
    (P + "safe-service/safe_hash.py", "RC4"),
    (B + "modern_app.bin", "MD5"),
    (B + "modern_app.bin", "RSA"),
]

key = {
    "expected": [{"file": f, "algorithm": a, "risk": r} for f, a, r in expected],
    "forbidden": [{"file": f, "algorithm": a} for f, a in forbidden],
}
(root / "answer_key.json").write_text(json.dumps(key, indent=2), encoding="utf-8")

print(f"Created {len(FILES)} mock service files and answer_key.json")
print(f"Answer key: {len(expected)} expected findings, {len(forbidden)} must-not-flag checks")