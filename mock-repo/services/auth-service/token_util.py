import hashlib

# We migrated away from md5 and DES in 2024.
OLD_NOTE = "md5, sha1 and DES are no longer used here"


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()
