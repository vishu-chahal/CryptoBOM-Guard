import hashlib
from Crypto.PublicKey import RSA

def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

key = RSA.generate(1024)