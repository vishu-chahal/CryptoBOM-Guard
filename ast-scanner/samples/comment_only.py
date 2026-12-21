# We removed md5 and DES from this module last year.
# Old code used hashlib.md5 here, but it is gone now.
import hashlib

NOTE = "md5 and sha1 are deprecated, do not use them"


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()