# Wheel toolchain check

On one Linux x86-64 host with glibc 2.43, the hash-locked Hatchling 1.27.0 fixture produced the same complete wheel under these runtimes:

| Interpreter | Runtime zlib | Canonical wheel SHA-256 |
| --- | --- | --- |
| CPython 3.12.12 standalone | 1.3.1 | `e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d` |
| CPython 3.12.3 standalone (20240415) | 1.2.13 | `e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d` |
| Ubuntu Noble CPython 3.12.3-1, extracted `.deb` | 1.3.1 (host) | `e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d` |
| Same Ubuntu interpreter, Noble `zlib1g` `1.3.dfsg-3.1ubuntu2` | 1.3 | `e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d` |

The two standalone proofs also produced the same alternate wheel, `0648097325c3d5bfdc97f3984b8e6e24e17cd1d4462f365246bf9f0d94c61710`. Their four-member ZIP fingerprints matched, including path order, timestamp, mode, flags, compression method, payload digest, and raw compressed digest. This **did not reproduce** the previously reported `d41ca2f6…3000` result. Neither a Python patch-level cause nor a zlib cause is established. To resolve the discrepancy, compare the original `d41…` wheel bytes and the original build environment against this fingerprint. Four distinct hosts or containers have not yet been verified.

After installing `requirements-dev.txt` with `--require-hashes` in two clean virtual environments, run:

```bash
"$PY31212_VENV/bin/python" examples/rebuild-proof/prove.py --zip-fingerprint > proof-31212.json
"$PY3123_VENV/bin/python" examples/rebuild-proof/prove.py --zip-fingerprint > proof-3123.json
diff -u <(jq '{publisher_sha256,alternate_sha256,zip}' proof-31212.json) \
        <(jq '{publisher_sha256,alternate_sha256,zip}' proof-3123.json)
PYTHONPATH=src "$PY3123_VENV/bin/python" -m mona.cli doctor --pm2 "$PM2"
```

The last command exited `10` with `PYTHON_VERSION_MISMATCH` on the 3.12.3 standalone interpreter; it exited `0` on 3.12.12 with the same PM2 executable. `pytest -q tests/test_doctor.py` confirms a witness on the wrong toolchain refuses with `TOOLCHAIN_MISMATCH` before copying source or producing evidence. Wheel repacking is not applied: the signed recipe and passport bind exact publisher bytes. A future normalized recipe must be versioned and used by both publisher and witnesses, not applied to a candidate after signing.
