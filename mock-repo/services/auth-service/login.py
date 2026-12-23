import hashlib
from Crypto.PublicKey import RSA


def hash_password(password):
    # legacy hashing, still used for old accounts
    return hashlib.md5(password.encode()).hexdigest()


def make_signing_key():
    return RSA.generate(1024)


def fingerprint(data):
    return hashlib.new("sha1", data).hexdigest()
