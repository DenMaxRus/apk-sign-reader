"""Tests for apk_sign_reader.certs (X.509 decoding)."""
import datetime
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apk_sign_reader import decode_public_key, decode_subject


def make_cert_der():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Signer")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    pub = key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return cert.public_bytes(Encoding.DER), pub


def test_decode_subject():
    der, _ = make_cert_der()
    assert decode_subject(der) == "CN=Test Signer"

def test_decode_subject_invalid():
    assert decode_subject(b"not a certificate") == ""

def test_decode_public_key():
    _, pub = make_cert_der()
    result = decode_public_key(pub)
    assert "secp256r1" in result
    assert decode_public_key(b"garbage") == ""
