import hashlib
from Crypto.Cipher import AES


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encrypt(key, nonce, data):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.encrypt(data)
