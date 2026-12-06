# Exact-wheel feasibility check

Builds an owned benign package in separate temporary source directories, with a pinned Hatchling toolchain and fixed source epoch. Two builds use the same source and different Python hash seeds; a third changes only a harmless string while keeping the package version unchanged. The script compares the SHA-256 of the complete wheels and exits nonzero unless the first two match and the third differs. It does not install or run the fixture wheels.

Pass `--zip-fingerprint` to compare member order, metadata, uncompressed digests, and the raw compressed bytes across runtimes. See [the recorded comparison](../../evidence/rebuild-toolchain.md).

From the repository root on Linux with Python 3.12 and pip:

```bash
base_python=$(realpath "$(command -v python3.12)")
"$base_python" -m venv --without-pip .mona-research/rebuild/proof-venv
proof_python="$PWD/.mona-research/rebuild/proof-venv/bin/python"
"$base_python" -m pip --isolated --python "$proof_python" install --only-binary=:all: --require-hashes -r examples/rebuild-proof/build-requirements.txt
"$proof_python" examples/rebuild-proof/prove.py
```

Verified December 6, 2026 with Python 3.12.12. Both same-source SHA-256 digests were `e45180eba182d4d80a4f0d8f409e0e8abdef0fdc120eb565f75429bc70ba960d`; the alternate digest was `0648097325c3d5bfdc97f3984b8e6e24e17cd1d4462f365246bf9f0d94c61710`. An immediate repeat produced identical JSON output. Build-tool downloads are hash-locked. The proof runs the known fixture through separate build roots on **one host**; it is not isolation, builder independence, deployment, provenance, protocol, or testnet evidence. Do not use this runner for unreviewed packages.
