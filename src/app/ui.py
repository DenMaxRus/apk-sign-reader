"""Simple tkinter UI: pick an APK, show all signature fields in a tree.

UI layer only - all parsing is done by the apk_sign_reader library.
The tree is hierarchical: sections -> pairs -> signers -> lineage nodes.
"""
from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog, ttk

from apk_sign_reader import alg_name, decode_public_key, decode_subject, parse_apk, version_name
from apk_sign_reader.models import ApkInfo


def hexcol(value: bytes, limit: int = 48) -> str:
    h = value.hex()
    return h if len(h) <= limit * 2 else h[:limit * 2] + "..."


def rows_from_info(info: ApkInfo):
    """Yield (parent_path, item, version, hex, decimal/string).

    parent_path "" means a top-level item; parent paths themselves become
    tree nodes. Values are 5-tuples for the tree columns.
    """
    def row(parent, item, version, value: bytes, dec=None, text=None):
        yield (parent, item, version, hexcol(value),
               str(dec) if dec is not None else (text if text is not None else ""))

    # detected scheme versions summary
    detected = []
    if info.v1_entries:
        detected.append("v1")
    sb = info.signing_block
    if sb:
        for pair in sb.pairs:
            v = version_name(pair.block_id)
            if v not in detected:
                detected.append(v)
    if info.v4:
        detected.append("v4")

    # ---- APK
    p = "APK"
    yield (p, "file", "", "", info.path)
    yield (p, "size", "", "", str(info.size))
    yield (p, "schemes detected", ", ".join(detected) or "none", "", "")

    # ---- v1 (JAR signing)
    p = "V1 (JAR)"
    if info.v1_entries:
        for e in info.v1_entries:
            yield (p, e.name, "v1", "", str(e.size))
    else:
        yield (p, "no META-INF entries", "v1", "", "")

    # ---- APK signing block
    if sb is None:
        yield ("APK Signing Block", "not found", "", "", "")
    else:
        p = "APK Signing Block"
        yield (p, "offset", "", "", f"0x{sb.offset:x}")
        yield (p, "size", "", "", str(sb.size))
        yield (p, "magic", "", sb.magic.encode(), sb.magic)

        for pair in sb.pairs:
            ppair = f"{p}/Pair {pair.block_id:#010x}"
            ver = version_name(pair.block_id)
            yield (ppair, "block name", ver, "", pair.block_name)
            yield (ppair, "value size", ver, "", str(len(pair.value)))
            for signer in pair.signers:
                psigner = f"{ppair}/Signer #{signer.index}"
                if signer.min_sdk is not None:
                    yield (psigner, "min SDK", ver, "", str(signer.min_sdk))
                    yield (psigner, "max SDK", ver, "", str(signer.max_sdk))
                    match = "OK" if (signer.signed_min_sdk == signer.min_sdk
                                     and signer.signed_max_sdk == signer.max_sdk) else "MISMATCH"
                    yield (psigner, "SDK match", ver, "", match)
                for sig in signer.signatures:
                    yield (psigner, "signature", ver, sig.value, sig.alg_name)
                for i, cert in enumerate(signer.certs):
                    yield (psigner, f"certificate #{i}", ver, cert, decode_subject(cert))
                for d in signer.digests:
                    yield (psigner, f"digest ({alg_name(d.alg_id)})", ver, d.value, "")
                for attr in signer.attributes:
                    yield (psigner, f"attribute {attr.attr_name}", ver, attr.value, "")
                yield (psigner, "public key", ver, signer.public_key, decode_public_key(signer.public_key))
                if signer.lineage:
                    pline = f"{psigner}/Lineage"
                    for i, n in enumerate(signer.lineage):
                        yield (pline, f"node #{i}", ver, n.cert, decode_subject(n.cert))
                        yield (pline, f"node #{i} flags", ver, b"", str(n.flags))
                        yield (pline, f"node #{i} alg", ver, b"", alg_name(n.sig_alg_id))
                        yield (pline, f"node #{i} signature", ver, n.signature, "")
            if pair.lineage:
                pline = f"{ppair}/Lineage"
                yield (pline, "lineage version", ver, b"", str(pair.lineage_version or 0))
                for i, n in enumerate(pair.lineage):
                    yield (pline, f"node #{i}", ver, n.cert, decode_subject(n.cert))
                    yield (pline, f"node #{i} flags", ver, b"", str(n.flags))
                    yield (pline, f"node #{i} alg", ver, b"", alg_name(n.sig_alg_id))
                    yield (pline, f"node #{i} signature", ver, n.signature, "")

    # ---- v4
    if info.v4:
        v4 = info.v4
        p = "V4 (.apk.idsig)"
        yield (p, "file", "v4", "", v4.path)
        yield (p, "version", "v4", "", str(v4.version))
        hi = v4.hashing_info
        yield (p, "hash algorithm", "v4", b"", "SHA256" if hi.hash_algorithm == 1 else "")
        yield (p, "log2 block size", "v4", b"", str(hi.log2_block_size))
        yield (p, "salt", "v4", hi.salt, "")
        yield (p, "raw root hash", "v4", hi.raw_root_hash, "")
        for i, si in enumerate(v4.signing_infos):
            pi = f"{p}/Signing info #{i}"
            iv = version_name(si.block_id) if si.block_id is not None else "v4"
            yield (pi, "apk digest", iv, si.apk_digest, "")
            yield (pi, "certificate", iv, si.certificate, decode_subject(si.certificate))
            yield (pi, "additional data", iv, si.additional_data, "")
            yield (pi, "public key", iv, si.public_key, decode_public_key(si.public_key))
            yield (pi, "signature", iv, si.signature, alg_name(si.signature_algorithm_id))
        yield (p, "merkle tree size", "v4", b"", str(v4.merkle_tree_size))


def main():
    root = tk.Tk()
    root.title("APK Signature Reader")
    root.geometry("1100x650")

    toolbar = ttk.Frame(root)
    toolbar.pack(fill=tk.X, padx=8, pady=6)
    path_var = tk.StringVar()
    ttk.Button(toolbar, text="Open APK...", command=lambda: open_apk(root, path_var)).pack(side=tk.LEFT)
    ttk.Entry(toolbar, textvariable=path_var, width=90).pack(side=tk.LEFT, padx=8)

    columns = ("version", "hex", "decimal / string")
    tree = ttk.Treeview(root, columns=columns, show="tree headings")
    tree.heading("#0", text="Item")
    tree.column("#0", width=260)
    for c, w in zip(columns, (70, 360, 300)):
        tree.heading(c, text=c.capitalize())
        tree.column(c, width=w)
    tree.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

    def ensure_node(nodes, path):
        """Create tree nodes for a parent path (creating ancestors as needed)."""
        if not path:
            return ""
        if path in nodes:
            return nodes[path]
        parts = path.split("/")
        parent = ensure_node(nodes, "/".join(parts[:-1]))
        nodes[path] = tree.insert(parent, tk.END, text=parts[-1], open=True)
        return nodes[path]

    def open_apk(root, path_var):
        path = filedialog.askopenfilename(title="Select APK", filetypes=[("APK files", "*.apk"), ("All files", "*.*")])
        if not path:
            return
        path_var.set(path)
        v4 = path + ".idsig"
        tree.delete(*tree.get_children())
        try:
            info = parse_apk(path, v4 if os.path.exists(v4) else None)
        except Exception as e:
            tree.insert("", tk.END, values=("ERROR", str(e), ""))
            return
        nodes = {}
        for parent, item, version, hexv, dec in rows_from_info(info):
            pid = ensure_node(nodes, parent)
            tree.insert(pid, tk.END, text=item, values=(version, hexv, dec))

    root.mainloop()


if __name__ == "__main__":
    main()
