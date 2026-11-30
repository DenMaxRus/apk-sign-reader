"""apk_sign_reader - library for reading APK signing blocks (v1/v2/v3/v3.1/v3.2/v4).

Pure library: no UI code, no entry points.
"""
from .models import (
    ApkInfo,
    Attribute,
    ContentDigest,
    LineageNode,
    Pair,
    SigningBlock,
    Signature,
    Signer,
    V1Entry,
    V4HashingInfo,
    V4SigningInfo,
    V4SignatureFile,
)
from .reader import (
    alg_name,
    find_apk_signing_block,
    parse_apk,
    parse_apk_bytes,
    parse_lineage,
    parse_pairs,
    parse_signer_v2,
    parse_signer_v3,
    parse_v4_bytes,
    parse_v4_file,
    verify_v4_root_hash,
    version_name,
)
from .certs import decode_public_key, decode_subject

__all__ = [
    "ApkInfo", "Attribute", "ContentDigest", "LineageNode", "Pair", "SigningBlock",
    "Signature", "Signer", "V1Entry", "V4HashingInfo", "V4SigningInfo", "V4SignatureFile",
    "alg_name", "find_apk_signing_block", "parse_apk", "parse_apk_bytes", "parse_lineage",
    "parse_pairs", "parse_signer_v2", "parse_signer_v3", "parse_v4_bytes", "parse_v4_file",
    "verify_v4_root_hash", "decode_public_key", "decode_subject", "version_name",
]
