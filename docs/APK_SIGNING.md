# APK Signing Schemes — Reference

Compiled from AOSP `apksig` source code and source.android.com documentation
(https://source.android.com/docs/security/features/apksigning).

---

## 1. Overview

Android supports five APK signature schemes:

| Scheme | Android version | Location | Purpose |
|---|---|---|---|
| v1 (JAR) | Android 1.0+ | ZIP entries under `META-INF/` | Per-entry signatures; vulnerable to stripping attacks |
| v2 | Android 7.0 (API 24) | APK Signing Block | Whole-file signature; protects the entire file |
| v3 | Android 9 (API 28) | APK Signing Block | Per-signer blocks; key rotation; Proof of Rotation |
| v3.1 | Android 11 (API 30) | APK Signing Block | Rotation min SDK version attribute; full verification required |
| v3.2 | Android 17 (API 37) | APK Signing Block | Post-quantum cryptography (hybrid classical + PQC) |
| v4 | Android 11 (API 30) | Separate `<apk name>.apk.idsig` file | fs-verity Merkle tree; incremental installation |

Key facts:

- **All numeric fields in the APK Signing Block are little-endian** (uint32 length prefixes, uint64 sizes).
- v2+ signatures do **not** cover the APK Signing Block itself.
- The APK Signing Block sits **between the last ZIP entry data and the Central Directory**, and is **4 KB aligned**.
- Android 11+ requires full verification of v3 (partial verification is not allowed).
- v4 is not inside the APK; it is a separate signature file used by the filesystem (fs-verity).

---

## 2. APK Signing Block layout

```
+0    uint64  size in bytes (excluding this field itself)
+8    ID-value pairs:
        uint64 length (= 4 + value size)
        uint32 id
        value (length - 4 bytes)
-24   uint64 size (same value as at +0)
-16   16-byte magic: "APK Sig Block 42"
```

Total block length = 8 + size. The size field includes the pairs, the trailing
size field (8 bytes) and the magic (16 bytes), so the pairs region is
`block[8 : 8 + size - 24]`.

### Known block IDs

| ID | Meaning |
|---|---|
| `0x7109871A` | v2 signing block |
| `0xF05368C0` | v3 signing block |
| `0x1B93AD61` | v3.1 signing block |
| `0x70E1C89F` | v3.2 hybrid PQC block |
| `0x42726577` | v4 verity padding block (`"pBrew"` reversed) |
| `0x2B09189E` | v1 source stamp (certification) |
| `0x6DFF800D` | v2 source stamp (certification) |

---

## 3. Scheme v2

Block value structure:

```
length-prefixed sequence of signers:
  length-prefixed sequence of v2 signers
```

Each v2 signer:

```
length-prefixed signed data
length-prefixed signatures
length-prefixed public key (X.509 SubjectPublicKeyInfo DER)
```

Signed data:

```
length-prefixed sequence of content digests (per chunk)
length-prefixed sequence of certificates (DER)
length-prefixed sequence of attributes
```

Attribute IDs:

- `0xBEEFF00D` — Stripping protection value. If a v3 signature exists, the value
  is `3`; otherwise `2`. It signals which scheme version protects the file.

Verification order (from `V2SchemeVerifier`): digests → certificates → attributes.

---

## 4. Scheme v3

Each v3 signer (inside a length-prefixed sequence of signers):

```
length-prefixed signed data
uint32 min SDK version
uint32 max SDK version
length-prefixed signatures
length-prefixed public key
```

Signed data order (must be parsed in this exact order):

```
length-prefixed digests
length-prefixed certificates
uint32 min SDK version          (must match the outer min SDK)
uint32 max SDK version          (must match the outer max SDK)
length-prefixed additional attributes
```

Attribute IDs:

- `0x3BA06F8C` — Proof of Rotation (contains the signing certificate lineage).

### Signing certificate lineage (Proof of Rotation)

Format (little-endian):

```
uint32 version (currently 0)
length-prefixed sequence of nodes, oldest first:
  length-prefixed signed data:
    length-prefixed certificate (DER)
    uint32 signature algorithm id of that certificate
  uint32 flags (currently 0)
  uint32 signature algorithm id used to sign the next node's certificate
  length-prefixed signature
```

Each node's signature is verified against the previous node's public key
(classical) or key (PQC in v3.2). A signer with a lineage proves its key was
reached through a chain of rotations from the original key.

---

## 5. Scheme v3.1

- Block ID `0x1B93AD61`; same signer format as v3.
- Adds attribute `0x559F8B02` — Rotation min SDK version (uint32): the minimum
  SDK version at which the rotation is enforced.
- Adds attribute `0xC2A6B3BA` — Rotation on dev release flag.
- The v3.1 block carries the lineage at the top level (after the signers
  sequence), in addition to the proof-of-rotation attribute inside signers.
- Android 11+ requires full verification of v3.1.

---

## 6. Scheme v3.2 (hybrid post-quantum)

- Block ID `0x70E1C89F`.
- Must contain **exactly two signers**: one classical (e.g., RSA/ECDSA) and one
  PQC (ML-DSA-65 or ML-DSA-87), targeting the same SDK version range.
- Same signer format as v3; PQC keys/signatures are length-prefixed blobs.
- Verified on Android 17+ (API 37).

---

## 7. Scheme v4

Stored in a separate file named `<apk name>.apk.idsig` (Android 11+). File
format (little-endian):

```
int32 version (currently 2)
length-prefixed hashing info:
  int32 hash algorithm (1 = SHA-256)
  byte  log2 block size (12 = 4096 bytes)
  length-prefixed salt
  length-prefixed raw root hash
length-prefixed signing info:
  length-prefixed APK digest (SHA-256 of whole APK, or v2/v3 content digest)
  length-prefixed certificate (DER)
  length-prefixed additional data
  length-prefixed public key
  int32 signature algorithm id
  length-prefixed signature
[optional length-prefixed additional SigningInfoBlocks (multi-signer, v3.1)]
[optional Merkle tree (fs-verity hash tree)]
```

- The raw root hash is `SHA-256(salt + first Merkle tree page)` — verifiable
  without the whole tree.
- APK digest priority: v3 content digest > v2 content digest > SHA-256 of the
  whole file.
- Signature algorithm IDs for v4 use the `VERITY` variants:
  `0x0421` RSA PKCS1-SHA256, `0x0423` ECDSA-SHA256, `0x0425` DSA-SHA256.
- The v4 padding block (`0x42726577`) inside the APK Signing Block reserves
  space so the block layout stays stable when the `.idsig` file is generated.

---

## 8. Signature algorithm IDs

| ID | Algorithm |
|---|---|
| `0x0101` | RSA-PSS with SHA-256 |
| `0x0102` | RSA-PSS with SHA-512 |
| `0x0103` | RSA PKCS1 v1.5 with SHA-256 |
| `0x0104` | RSA PKCS1 v1.5 with SHA-512 |
| `0x0201` | ECDSA with SHA-256 |
| `0x0202` | ECDSA with SHA-512 |
| `0x0301` | DSA with SHA-256 |
| `0x0421` | VERITY RSA PKCS1 v1.5 with SHA-256 (v4) |
| `0x0423` | VERITY ECDSA with SHA-256 (v4) |
| `0x0425` | VERITY DSA with SHA-256 (v4) |

---

## 9. Scheme v1 (JAR signing)

Not part of the APK Signing Block; lives in ZIP entries:

- `META-INF/MANIFEST.MF` — per-file digests (SHA-256/SHA-1/MD5)
- `META-INF/*.SF` — digests of manifest sections
- `META-INF/*.RSA` / `*.DSA` / `*.EC` — PKCS#7 signature blocks

Vulnerable to stripping attacks (entries and signature files can be removed
without breaking v1 verification), which is why v2+ whole-file signatures and
the stripping protection attribute exist.

---

## 10. Parsing rules summary

1. Locate the ZIP End of Central Directory (`PK\x05\x06`); read Central
   Directory offset (use Zip64 EOCD `PK\x06\x06` when fields are maxed out).
2. Search for magic `APK Sig Block 42` before the Central Directory.
3. Read the uint64 size at `magic_pos - 8`; block start =
   `magic_pos + 16 - 8 - size`.
4. Pairs run from offset 8 to `size - 24`; each pair is
   `uint64 length (= 4 + value), uint32 id, value`.
5. All length-prefixed fields inside pair values are uint32, little-endian.
6. Signed data fields must be parsed in the documented order; order matters.
