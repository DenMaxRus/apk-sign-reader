"""APK signing block reader library.

Structures implemented from AOSP apksig sources and source.android.com docs:
  https://source.android.com/docs/security/features/apksigning (v1, v2, v3, v3.1, v3.2, v4)

All numeric fields in the signing block are little-endian; length-prefixed
fields use uint32.
"""
from __future__ import annotations

import hashlib
import io
import struct
import zipfile

from .models import (
    ApkInfo,
    Attribute,
    ContentDigest,
    LineageNode,
    Pair,
    SigningBlock,
    Signature,
    Signer,
    V4HashingInfo,
    V4SigningInfo,
    V4SignatureFile,
    V1Entry,
)

# ------------------------------------------------------------------ constants

APK_SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"  # 16 bytes, at end of block

V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0
V31_BLOCK_ID = 0x1B93AD61
V32_BLOCK_ID = 0x70E1C89F          # hybrid PQC block (Android 17), exactly 2 signers
V4_PADDING_BLOCK_ID = 0x42726577   # verity padding block
V1_SOURCE_STAMP_BLOCK_ID = 0x2B09189E
V2_SOURCE_STAMP_BLOCK_ID = 0x6DFF800D

STRIPPING_PROTECTION_ATTR_ID = 0xBEEFF00D
PROOF_OF_ROTATION_ATTR_ID = 0x3BA06F8C
ROTATION_MIN_SDK_VERSION_ATTR_ID = 0x559F8B02
ROTATION_ON_DEV_RELEASE_ATTR_ID = 0xC2A6B3BA

BLOCK_NAMES = {
    V2_BLOCK_ID: "APK Signature Scheme v2",
    V3_BLOCK_ID: "APK Signature Scheme v3",
    V31_BLOCK_ID: "APK Signature Scheme v3.1",
    V32_BLOCK_ID: "APK Signature Scheme v3.2 (hybrid PQC)",
    V4_PADDING_BLOCK_ID: "v4 verity padding",
    V1_SOURCE_STAMP_BLOCK_ID: "V1 source stamp (certification)",
    V2_SOURCE_STAMP_BLOCK_ID: "V2 source stamp (certification)",
}

BLOCK_VERSIONS = {
    V2_BLOCK_ID: "v2",
    V3_BLOCK_ID: "v3",
    V31_BLOCK_ID: "v3.1",
    V32_BLOCK_ID: "v3.2",
    V4_PADDING_BLOCK_ID: "v4",
    V1_SOURCE_STAMP_BLOCK_ID: "v1 stamp",
    V2_SOURCE_STAMP_BLOCK_ID: "v2 stamp",
}


def version_name(block_id: int) -> str:
    """Human-readable scheme version for a signing block ID."""
    return BLOCK_VERSIONS.get(block_id, f"unknown 0x{block_id:08x}")

ATTR_NAMES = {
    STRIPPING_PROTECTION_ATTR_ID: "Stripping protection (v2)",
    PROOF_OF_ROTATION_ATTR_ID: "Proof of rotation / lineage (v3)",
    ROTATION_MIN_SDK_VERSION_ATTR_ID: "Rotation min SDK version (v3.1)",
    ROTATION_ON_DEV_RELEASE_ATTR_ID: "Rotation on dev release (v3.1)",
}

SIG_ALGORITHMS = {
    0x0101: "RSA-PSS with SHA256",
    0x0102: "RSA-PSS with SHA512",
    0x0103: "RSA PKCS1 v1.5 with SHA256",
    0x0104: "RSA PKCS1 v1.5 with SHA512",
    0x0201: "ECDSA with SHA256",
    0x0202: "ECDSA with SHA512",
    0x0301: "DSA with SHA256",
    0x0421: "VERITY RSA PKCS1 v1.5 with SHA256",
    0x0423: "VERITY ECDSA with SHA256",
    0x0425: "VERITY DSA with SHA256",
}


def alg_name(alg_id: int) -> str:
    return SIG_ALGORITHMS.get(alg_id, f"unknown 0x{alg_id:04x}")


# ------------------------------------------------------------------ low-level reader

class Reader:
    """Little-endian reader over a bytes buffer."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def uint32(self) -> int:
        if self.remaining() < 4:
            raise ValueError("uint32 read out of range")
        v = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def uint64(self) -> int:
        if self.remaining() < 8:
            raise ValueError("uint64 read out of range")
        v = struct.unpack_from("<Q", self.data, self.pos)[0]
        self.pos += 8
        return v

    def byte(self) -> int:
        if self.remaining() < 1:
            raise ValueError("byte read out of range")
        v = self.data[self.pos]
        self.pos += 1
        return v

    def length_prefixed_bytes(self) -> bytes:
        n = self.uint32()
        if n < 0 or n > self.remaining():
            raise ValueError("length-prefixed field out of range")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk


# ------------------------------------------------------------------ zip / signing block

def find_apk_signing_block(data: bytes) -> tuple[int, int] | None:
    """Return (offset, size) of the APK Signing Block, or None.

    Layout (little-endian):
      +0    uint64 size in bytes (excluding this field; includes pairs + trailing size + magic)
      +8    ID-value pairs: uint64 length (= 4 + value), uint32 id, value
      -24   uint64 size (same as +0)
      -16   16 bytes magic "APK Sig Block 42"
    The block sits between the last ZIP entry data and the Central Directory.
    """
    i = data.rfind(b"PK\x05\x06")
    if i < 0:
        raise ValueError("EOCD not found - not a ZIP/APK")
    cd_size = struct.unpack_from("<I", data, i + 10)[0]
    cd_off = struct.unpack_from("<I", data, i + 16)[0]

    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF:      # Zip64
        j = data.rfind(b"PK\x06\x06", 0, i)
        if j >= 0:
            cd_size = struct.unpack_from("<Q", data, j + 24)[0]
            cd_off = struct.unpack_from("<Q", data, j + 32)[0]

    magic_pos = data.rfind(APK_SIGNING_BLOCK_MAGIC, 0, cd_off)
    if magic_pos < 0:
        return None
    block_size = struct.unpack_from("<Q", data, magic_pos - 8)[0]
    start = magic_pos + 16 - 8 - block_size
    if start < 0:
        raise ValueError("invalid signing block size")
    return start, block_size


def parse_pairs(block: bytes) -> list[tuple[int, bytes]]:
    """Yield (id, value) for each ID-value pair in the signing block."""
    r = Reader(block)
    size = r.uint64()
    pairs = block[8:8 + size - 24]   # size includes trailing size field (8) + magic (16)
    pr = Reader(pairs)
    result = []
    n = 0
    while pr.remaining() >= 8:
        length = pr.uint64()
        if length < 4 or length > pr.remaining():
            raise ValueError(f"bad pair #{n} length {length}")
        pid = pr.uint32()
        value = pr.data[pr.pos:pr.pos + length - 4]
        pr.pos += length - 4
        result.append((pid, value))
        n += 1
    return result


# ------------------------------------------------------------------ v2 / v3 parsing

def _parse_common_signed_data(signed_data: bytes, signer: Signer, has_sdk: bool) -> None:
    r = Reader(signed_data)
    digests_blob = r.length_prefixed_bytes()
    certs_blob = r.length_prefixed_bytes()
    if has_sdk:
        signer.signed_min_sdk = r.uint32()
        signer.signed_max_sdk = r.uint32()
    attrs_blob = r.length_prefixed_bytes()

    cr = Reader(certs_blob)
    while cr.remaining():
        signer.certs.append(cr.length_prefixed_bytes())

    gr = Reader(digests_blob)
    while gr.remaining():
        d = Reader(gr.length_prefixed_bytes())
        alg_id = d.uint32()
        signer.digests.append(ContentDigest(alg_id, alg_name(alg_id), d.length_prefixed_bytes()))

    ar = Reader(attrs_blob)
    while ar.remaining():
        a = Reader(ar.length_prefixed_bytes())
        attr_id = a.uint32()
        signer.attributes.append(
            Attribute(attr_id, ATTR_NAMES.get(attr_id, f"unknown 0x{attr_id:08x}"), a.data[a.pos:]))


def _parse_signatures(signatures_blob: bytes, signer: Signer) -> None:
    sr = Reader(signatures_blob)
    while sr.remaining():
        s = Reader(sr.length_prefixed_bytes())
        alg_id = s.uint32()
        signer.signatures.append(Signature(alg_id, alg_name(alg_id), s.length_prefixed_bytes()))


def parse_signer_v2(signer_block: bytes, index: int) -> Signer:
    r = Reader(signer_block)
    signer = Signer(index=index)
    signed_data = r.length_prefixed_bytes()
    signatures_blob = r.length_prefixed_bytes()
    signer.public_key = r.length_prefixed_bytes()
    _parse_common_signed_data(signed_data, signer, has_sdk=False)
    _parse_signatures(signatures_blob, signer)
    return signer


def parse_signer_v3(signer_block: bytes, index: int) -> Signer:
    """v3/v3.1/v3.2 signer: signed data, minSDK uint32, maxSDK uint32, signatures, public key."""
    r = Reader(signer_block)
    signer = Signer(index=index)
    signed_data = r.length_prefixed_bytes()
    signer.min_sdk = r.uint32()
    signer.max_sdk = r.uint32()
    signatures_blob = r.length_prefixed_bytes()
    signer.public_key = r.length_prefixed_bytes()
    _parse_common_signed_data(signed_data, signer, has_sdk=True)
    _parse_signatures(signatures_blob, signer)
    return signer


def parse_lineage(value: bytes) -> tuple[int, list[LineageNode]]:
    """Signing certificate lineage: uint32 version + length-prefixed nodes.

    Node: signed data (length-prefixed cert DER + uint32 cert alg id),
          uint32 flags, uint32 sig alg id, length-prefixed signature.
    """
    r = Reader(value)
    version = r.uint32()
    nodes = []
    while r.remaining():
        node = Reader(r.length_prefixed_bytes())
        signed_data = Reader(node.length_prefixed_bytes())
        cert = signed_data.length_prefixed_bytes()
        cert_alg_id = signed_data.uint32()
        flags = node.uint32()
        sig_alg_id = node.uint32()
        signature = node.length_prefixed_bytes()
        nodes.append(LineageNode(cert, cert_alg_id, alg_name(cert_alg_id),
                                 flags, sig_alg_id, alg_name(sig_alg_id), signature))
    return version, nodes


# ------------------------------------------------------------------ v4 (.apk.idsig file)

def parse_v4_bytes(data: bytes, path: str = "") -> V4SignatureFile:
    r = Reader(data)
    version = r.uint32()
    hashing_blob = r.length_prefixed_bytes()
    infos_blob = r.length_prefixed_bytes()
    merkle_tree = data[r.pos:]

    h = Reader(hashing_blob)
    hash_algorithm = h.uint32()
    log2_block_size = h.byte()
    salt = h.length_prefixed_bytes()
    raw_root_hash = h.length_prefixed_bytes()
    hashing_info = V4HashingInfo(hash_algorithm, log2_block_size, salt, raw_root_hash)

    def read_signing_info(ir: Reader, block_id=None) -> V4SigningInfo:
        return V4SigningInfo(
            apk_digest=ir.length_prefixed_bytes(),
            certificate=ir.length_prefixed_bytes(),
            additional_data=ir.length_prefixed_bytes(),
            public_key=ir.length_prefixed_bytes(),
            signature_algorithm_id=ir.uint32(),
            signature=ir.length_prefixed_bytes(),
            block_id=block_id,
        )

    ir = Reader(infos_blob)
    signing_infos = [read_signing_info(ir)]
    while ir.remaining():
        block_id = ir.uint32()
        ir = Reader(ir.length_prefixed_bytes())
        signing_infos.append(read_signing_info(ir, block_id))

    return V4SignatureFile(path, version, hashing_info, signing_infos, len(merkle_tree))


def parse_v4_file(path: str) -> V4SignatureFile:
    return parse_v4_bytes(open(path, "rb").read(), path)


def verify_v4_root_hash(v4: V4SignatureFile, merkle_tree: bytes) -> bool:
    """Recompute fs-verity raw root hash (salted SHA-256 of first Merkle tree page)."""
    if not merkle_tree:
        return False
    return hashlib.sha256(v4.hashing_info.salt + merkle_tree).digest() == v4.hashing_info.raw_root_hash


# ------------------------------------------------------------------ top-level API

def parse_apk_bytes(data: bytes, path: str = "") -> ApkInfo:
    """Parse an APK from raw bytes (no file I/O)."""
    info = ApkInfo(path=path, size=len(data))

    # v1: JAR signing entries under META-INF/
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
        info.v1_entries = [V1Entry(n, zf.getinfo(n).file_size)
                           for n in zf.namelist() if n.startswith("META-INF/")]
    except zipfile.BadZipFile:
        pass

    # APK Signing Block (v2/v3/v3.1/v3.2 + v4 padding + source stamps)
    loc = find_apk_signing_block(data)
    if loc is not None:
        start, size = loc
        block = data[start:start + 8 + size]
        sb = SigningBlock(offset=start, size=size, magic=block[-16:].decode(errors="replace"))
        for pid, value in parse_pairs(block):
            pair = Pair(pid, BLOCK_NAMES.get(pid, f"unknown id 0x{pid:08x}"), value)
            if pid in (V2_BLOCK_ID, V3_BLOCK_ID, V31_BLOCK_ID, V32_BLOCK_ID):
                r = Reader(value)
                signers_blob = r.length_prefixed_bytes()
                sr = Reader(signers_blob)
                idx = 0
                while sr.remaining():
                    blob = sr.length_prefixed_bytes()
                    signer = parse_signer_v2(blob, idx) if pid == V2_BLOCK_ID else parse_signer_v3(blob, idx)
                    # proof-of-rotation attribute holds the per-signer lineage
                    for attr in signer.attributes:
                        if attr.attr_id == PROOF_OF_ROTATION_ATTR_ID:
                            _, nodes = parse_lineage(attr.value)
                            signer.lineage = nodes
                    pair.signers.append(signer)
                    idx += 1
                # v3.1 also carries a top-level lineage after the signers
                if pid == V31_BLOCK_ID and r.remaining():
                    version, nodes = parse_lineage(value[r.pos:])
                    pair.lineage_version = version
                    pair.lineage = nodes
            sb.pairs.append(pair)
        info.signing_block = sb

    return info


def parse_apk(path: str, v4_path: str | None = None) -> ApkInfo:
    """Parse an APK file; optionally attach a v4 .apk.idsig file."""
    info = parse_apk_bytes(open(path, "rb").read(), path)
    if v4_path:
        info.v4 = parse_v4_file(v4_path)
    return info
