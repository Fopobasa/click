# Static input for the security gate. This function is never called.
import hashlib


def demo_digest():
    return hashlib.md5(b"coursework", usedforsecurity=True).hexdigest()
