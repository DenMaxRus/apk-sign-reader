# apk-sign-reader

Reads APK signing blocks (v1/v2/v3/v3.1/v3.2/v4) and shows all signature
fields in a table (hex + decimal/string values).

## Layout

- `src/apk_sign_reader/` — pure library (`models.py`, `reader.py`, `certs.py`; no UI code)
- `src/app/ui.py` — tkinter UI (file picker + results table)
- `main.py` — entry point that launches the UI
- `tests/` — pytest tests for the library (UI excluded)
- `docs/APK_SIGNING.md` — reference on signing block structures

## Run

```sh
uv sync
uv run python main.py
```

## Library usage

```python
from apk_sign_reader import parse_apk, parse_apk_bytes, decode_subject

info = parse_apk("example.apk", v4_path="example.apk.idsig")  # v4 path optional
print(info.signing_block)
for pair in info.signing_block.pairs:
    for signer in pair.signers:
        for cert in signer.certs:
            print(decode_subject(cert))
```

## Tests

```sh
uv run pytest
```
