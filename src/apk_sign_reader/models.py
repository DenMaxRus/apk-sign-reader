"""Data model for parsed APK signature data."""
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Signature:
    alg_id: int
    alg_name: str
    value: bytes


@dataclass
class ContentDigest:
    alg_id: int
    alg_name: str
    value: bytes


@dataclass
class Attribute:
    attr_id: int
    attr_name: str
    value: bytes


@dataclass
class LineageNode:
    cert: bytes
    cert_alg_id: int
    cert_alg_name: str
    flags: int
    sig_alg_id: int
    sig_alg_name: str
    signature: bytes


@dataclass
class Signer:
    index: int
    min_sdk: Optional[int] = None
    max_sdk: Optional[int] = None
    signed_min_sdk: Optional[int] = None
    signed_max_sdk: Optional[int] = None
    signatures: list[Signature] = field(default_factory=list)
    certs: list[bytes] = field(default_factory=list)
    digests: list[ContentDigest] = field(default_factory=list)
    attributes: list[Attribute] = field(default_factory=list)
    public_key: bytes = b""
    lineage: Optional[list[LineageNode]] = None  # proof-of-rotation attribute (v3)


@dataclass
class Pair:
    block_id: int
    block_name: str
    value: bytes
    signers: list[Signer] = field(default_factory=list)
    lineage: Optional[list[LineageNode]] = None
    lineage_version: Optional[int] = None


@dataclass
class SigningBlock:
    offset: int
    size: int
    magic: str
    pairs: list[Pair] = field(default_factory=list)


@dataclass
class V1Entry:
    name: str
    size: int


@dataclass
class V4HashingInfo:
    hash_algorithm: int
    log2_block_size: int
    salt: bytes
    raw_root_hash: bytes


@dataclass
class V4SigningInfo:
    apk_digest: bytes
    certificate: bytes
    additional_data: bytes
    public_key: bytes
    signature_algorithm_id: int
    signature: bytes
    block_id: Optional[int] = None


@dataclass
class V4SignatureFile:
    path: str
    version: int
    hashing_info: V4HashingInfo
    signing_infos: list[V4SigningInfo]
    merkle_tree_size: int


@dataclass
class ApkInfo:
    path: str
    size: int
    v1_entries: list[V1Entry] = field(default_factory=list)
    signing_block: Optional[SigningBlock] = None
    v4: Optional[V4SignatureFile] = None
