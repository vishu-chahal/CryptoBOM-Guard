from pathlib import Path

samples = Path(__file__).parent / "samples"
samples.mkdir(exist_ok=True)

junk = b"\x00\x01\x02\x03" * 16

# Fake legacy binary: MD5 constants, RSA OID, OpenSSL MD5 symbols
legacy = (junk
          + bytes.fromhex("78a46ad756b7c7e8")
          + junk
          + bytes.fromhex("06092a864886f70d010101")
          + junk
          + b"EVP_md5\x00MD5_Init\x00")
(samples / "legacy_app.bin").write_bytes(legacy)

# Fake modern binary: AES only
modern = junk + bytes.fromhex("637c777bf26b6fc5") + junk + b"EVP_aes_256_gcm\x00"
(samples / "modern_app.bin").write_bytes(modern)

print("Sample binaries created")