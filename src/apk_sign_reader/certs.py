"""X.509 certificate decoding helpers (library feature, requires 'cryptography')."""
from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_der_public_key


def decode_subject(der: bytes) -> str:
    """RFC 4514 subject name of an X.509 DER certificate, or "" on failure."""
    try:
        return x509.load_der_x509_certificate(der).subject.rfc4514_string()
    except Exception:
        return ""


def decode_public_key(der: bytes) -> str:
    """Human-readable public key summary, or "" on failure."""
    try:
        key = load_der_public_key(der)
        name = type(key).__name__
        if hasattr(key, "curve"):
            return f"{name} ({key.curve.name})"
        if hasattr(key, "key_size"):
            return f"{name} ({key.key_size} bits)"
        return name
    except Exception:
        return ""
