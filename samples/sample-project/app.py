"""Sample application file used to demonstrate offline CBOM scanning."""

import hashlib


def legacy_digest(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def modern_digest(payload: bytes) -> str:
    return hashlib.sha384(payload).hexdigest()


# Example references for offline discovery:
# rsa.generate_private_key(public_exponent=65537, key_size=2048)
# AES-256-GCM and X25519MLKEM768 hybrid key exchange
