"""Tests for the apk_sign_reader library (non-UI code), pytest style.

Run from the project root (after pytest is installed):
    pytest
"""
import hashlib
import io
import struct
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from apk_sign_reader import (
    alg_name,
    find_apk_signing_block,
    parse_apk,
    parse_apk_bytes,
    parse_lineage,
    parse_pairs,
    parse_signer_v2,
    parse_signer_v3,
    parse_v4_bytes,
    verify_v4_root_hash,
    version_name,
)
from apk_sign_reader.reader import Reader
from apk_sign_reader.reader import (
    APK_SIGNING_BLOCK_MAGIC,
    PROOF_OF_ROTATION_ATTR_ID,
    STRIPPING_PROTECTION_ATTR_ID,
    V2_BLOCK_ID,
    V31_BLOCK_ID,
    V3_BLOCK_ID,
)


# ---------------------------------------------------------------- helpers

def u32(v): return struct.pack("<I", v)
def u64(v): return struct.pack("<Q", v)
def lp(b): return u32(len(b)) + b


def make_pair(pid, value):
    return u64(4 + len(value)) + u32(pid) + value


def make_block(pairs):
    pairs_blob = b"".join(pairs)
    size = len(pairs_blob) + 24          # pairs + trailing size field + magic
    return u64(size) + pairs_blob + u64(size) + APK_SIGNING_BLOCK_MAGIC


def make_apk(entries, block):
    """Minimal ZIP with the signing block inserted before the Central Directory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    zipdata = buf.getvalue()
    i = zipdata.rfind(b"PK\x05\x06")
    cd_off = struct.unpack_from("<I", zipdata, i + 16)[0]
    new = bytearray(zipdata[:cd_off] + block + zipdata[cd_off:])
    j = new.rfind(b"PK\x05\x06")
    struct.pack_into("<I", new, j + 16, cd_off + len(block))
    return bytes(new)


def make_v2_signer():
    digests = lp(u32(0x0103) + lp(b"\x11" * 32))
    certs = lp(b"\x30\x82\x04C" + b"C" * 50)
    attrs = lp(u32(STRIPPING_PROTECTION_ATTR_ID) + u32(3))
    signed_data = lp(digests) + lp(certs) + lp(attrs)
    signatures = lp(u32(0x0103) + lp(b"\x22" * 256))
    return lp(signed_data) + lp(signatures) + lp(b"\x30\x82\x01" + b"K" * 200)


def make_v3_signer(min_sdk=24, max_sdk=0x7FFFFFFF):
    digests = lp(u32(0x0201) + lp(b"\x33" * 32))
    certs = lp(b"\x30\x82\x03" + b"C" * 40)
    attrs = lp(u32(PROOF_OF_ROTATION_ATTR_ID) + make_lineage())
    signed_data = lp(digests) + lp(certs) + u32(min_sdk) + u32(max_sdk) + lp(attrs)
    signatures = lp(u32(0x0201) + lp(b"\x44" * 64))
    return lp(signed_data) + u32(min_sdk) + u32(max_sdk) + lp(signatures) + lp(b"\x30\x82\x01" + b"K" * 100)


def make_lineage():
    node1 = lp(lp(b"\x30\x82\x01" + b"A" * 30) + u32(0x0103)) + u32(0) + u32(0x0103) + lp(b"\x55" * 256)
    node2 = lp(lp(b"\x30\x82\x01" + b"B" * 30) + u32(0x0201)) + u32(0) + u32(0x0201) + lp(b"\x66" * 64)
    return u32(0) + lp(node1) + lp(node2)


# ---------------------------------------------------------------- fixtures

@pytest.fixture
def v4_data():
    salt = b"\x01" * 16
    tree = b"\x02" * 4096
    root = hashlib.sha256(salt + tree).digest()
    hashing = u32(1) + bytes([12]) + lp(salt) + lp(root)
    info1 = lp(b"\x11" * 32) + lp(b"\x30\x82\x01cert") + lp(b"") + lp(b"\x30key") + u32(0x0423) + lp(b"\x55" * 64)
    info2 = lp(b"\x22" * 32) + lp(b"\x30\x82\x01cert2") + lp(b"") + lp(b"\x30key2") + u32(0x0421) + lp(b"\x66" * 256)
    # first SigningInfo is stored raw (fields only); later ones are
    # blockId + length-prefixed info, per AOSP V4Signature.SigningInfos
    data = u32(2) + lp(hashing) + lp(info1 + u32(V31_BLOCK_ID) + lp(info2)) + tree
    return data, tree


# ---------------------------------------------------------------- tests

def test_reader_primitives():
    r = Reader(u32(1) + u64(2) + bytes([3]) + lp(b"abc"))
    assert r.uint32() == 1
    assert r.uint64() == 2
    assert r.byte() == 3
    assert r.length_prefixed_bytes() == b"abc"
    assert r.remaining() == 0


def test_length_prefixed_out_of_range():
    r = Reader(u32(100) + b"short")
    with pytest.raises(ValueError):
        r.length_prefixed_bytes()


def test_alg_name():
    assert alg_name(0x0103) == "RSA PKCS1 v1.5 with SHA256"
    assert alg_name(0x0201) == "ECDSA with SHA256"
    assert "unknown" in alg_name(0x9999)


def test_version_name():
    assert version_name(V2_BLOCK_ID) == "v2"
    assert version_name(V3_BLOCK_ID) == "v3"
    assert version_name(V31_BLOCK_ID) == "v3.1"
    assert version_name(0x70E1C89F) == "v3.2"
    assert version_name(0x42726577) == "v4"
    assert "unknown" in version_name(0x12345678)


def test_find_and_parse_pairs():
    block = make_block([make_pair(V2_BLOCK_ID, b"abc"), make_pair(V3_BLOCK_ID, b"defg")])
    apk = make_apk([("payload.bin", b"hello world")], block)
    loc = find_apk_signing_block(apk)
    assert loc is not None
    start, size = loc
    assert size == len(block) - 8
    assert apk[start:start + len(block)] == block
    assert parse_pairs(apk[start:start + 8 + size]) == [(V2_BLOCK_ID, b"abc"), (V3_BLOCK_ID, b"defg")]


def test_no_signing_block():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("x.bin", b"data")
    assert find_apk_signing_block(buf.getvalue()) is None


def test_zip64_eocd():
    block = make_block([make_pair(V2_BLOCK_ID, b"v")])
    base = 4096
    cd_off = base + len(block)
    zip64 = (b"PK\x06\x06" + u64(44) + u32(0) * 2 + u32(0) + u32(0)
             + u64(1) + u64(1) + u64(0) + u64(cd_off))
    eocd = b"PK\x05\x06" + b"\x00" * 14 + u32(0xFFFFFFFF) * 2 + u32(0)
    data = b"\x00" * base + block + zip64 + eocd
    assert find_apk_signing_block(data) == (base, len(block) - 8)


def test_parse_signer_v2():
    s = parse_signer_v2(make_v2_signer(), 0)
    assert s.min_sdk is None
    assert len(s.certs) == 1
    assert len(s.digests) == 1
    assert s.digests[0].alg_id == 0x0103
    assert s.digests[0].value == b"\x11" * 32
    assert s.signatures[0].alg_id == 0x0103
    assert len(s.signatures[0].value) == 256
    assert len(s.attributes) == 1
    assert s.attributes[0].attr_id == STRIPPING_PROTECTION_ATTR_ID
    assert s.attributes[0].value == u32(3)


def test_parse_signer_v3():
    s = parse_signer_v3(make_v3_signer(24, 0x7FFFFFFF), 0)
    assert s.min_sdk == 24
    assert s.max_sdk == 0x7FFFFFFF
    assert s.signed_min_sdk == 24
    assert s.signed_max_sdk == 0x7FFFFFFF
    assert s.signatures[0].alg_id == 0x0201
    assert len(s.attributes) == 1
    assert s.attributes[0].attr_id == PROOF_OF_ROTATION_ATTR_ID


def test_parse_lineage():
    version, nodes = parse_lineage(make_lineage())
    assert version == 0
    assert len(nodes) == 2
    assert nodes[0].cert_alg_id == 0x0103
    assert nodes[1].cert_alg_id == 0x0201
    assert nodes[0].sig_alg_id == 0x0103
    assert len(nodes[0].signature) == 256
    assert len(nodes[1].signature) == 64


def test_lineage_in_v3_attribute_and_v31_top_level():
    # v3: lineage inside proof-of-rotation attribute
    block = make_block([make_pair(V3_BLOCK_ID, lp(make_v3_signer()))])
    _, value = parse_pairs(block)[0]
    r = Reader(value)
    signer = parse_signer_v3(r.length_prefixed_bytes(), 0)
    _, nodes = parse_lineage(signer.attributes[0].value)
    assert len(nodes) == 2

    # v3.1: top-level lineage after the signers sequence
    v31_value = lp(lp(make_v3_signer())) + make_lineage()
    r = Reader(v31_value)
    sr = Reader(r.length_prefixed_bytes())
    s = parse_signer_v3(sr.length_prefixed_bytes(), 0)
    assert s.min_sdk == 24
    version, nodes = parse_lineage(v31_value[r.pos:])
    assert version == 0
    assert len(nodes) == 2


def test_parse_v4_bytes(v4_data):
    data, _ = v4_data
    v4 = parse_v4_bytes(data)
    assert v4.version == 2
    assert v4.hashing_info.hash_algorithm == 1
    assert v4.hashing_info.log2_block_size == 12
    assert v4.hashing_info.salt == b"\x01" * 16
    assert len(v4.signing_infos) == 2
    assert v4.signing_infos[0].block_id is None
    assert v4.signing_infos[1].block_id == V31_BLOCK_ID
    assert v4.signing_infos[0].signature_algorithm_id == 0x0423
    assert v4.merkle_tree_size == 4096


def test_verify_root_hash(v4_data):
    data, tree = v4_data
    v4 = parse_v4_bytes(data)
    assert verify_v4_root_hash(v4, tree)
    assert not verify_v4_root_hash(v4, b"\x03" * 4096)


def test_parse_apk_end_to_end(tmp_path):
    block = make_block([
        make_pair(V2_BLOCK_ID, lp(lp(make_v2_signer()))),
        make_pair(V3_BLOCK_ID, lp(lp(make_v3_signer()))),
        make_pair(V31_BLOCK_ID, lp(lp(make_v3_signer())) + make_lineage()),
    ])
    apk = make_apk([("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n"),
                    ("classes.dex", b"dex data")], block)
    path = tmp_path / "test.apk"
    path.write_bytes(apk)

    info = parse_apk(str(path))
    assert info.size == len(apk)
    assert len(info.v1_entries) == 1
    assert info.v1_entries[0].name == "META-INF/MANIFEST.MF"

    sb = info.signing_block
    assert sb is not None
    assert sb.magic == "APK Sig Block 42"
    assert len(sb.pairs) == 3

    v2 = sb.pairs[0]
    assert v2.block_id == V2_BLOCK_ID
    assert len(v2.signers) == 1
    assert v2.signers[0].digests[0].alg_id == 0x0103

    v3 = sb.pairs[1]
    assert v3.block_id == V3_BLOCK_ID
    assert len(v3.signers) == 1
    # proof-of-rotation attribute parsed into per-signer lineage
    assert v3.signers[0].lineage is not None and len(v3.signers[0].lineage) == 2

    v31 = sb.pairs[2]
    assert v31.block_id == V31_BLOCK_ID
    assert len(v31.signers) == 1
    assert v31.signers[0].min_sdk == 24
    assert len(v31.lineage) == 2
    assert v31.lineage_version == 0
