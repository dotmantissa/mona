from __future__ import annotations

from argparse import ArgumentParser
import hashlib
import json
from pathlib import Path
import shutil
from struct import unpack_from
import subprocess
import sys
import tempfile
from zipfile import ZipFile
import zlib


def build_wheel(fixture: Path, root: Path, *, seed: int, alternate: bool = False) -> str:
    source = root / "source"
    output = root / "dist"
    source.mkdir(parents=True)
    output.mkdir()
    shutil.copyfile(fixture / "pyproject.toml", source / "pyproject.toml")
    package = "mona_release_fixture"
    shutil.copytree(fixture / package, source / package)
    if alternate:
        (source / package / "__init__.py").write_text(
            'RELEASE_MESSAGE = "Mona alternate benign fixture"\n', encoding="utf-8"
        )

    invocation = "from hatchling.build import build_wheel; import sys; build_wheel(sys.argv[1])"
    subprocess.run(
        [sys.executable, "-s", "-c", invocation, str(output)],
        cwd=source,
        env={
            "HOME": str(root),
            "LC_ALL": "C",
            "TZ": "UTC",
            "SOURCE_DATE_EPOCH": "1767225600",
            "PYTHONHASHSEED": str(seed),
        },
        umask=0o022,
        timeout=30,
        check=True,
    )
    wheels = sorted(output.glob("*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(f"expected one wheel, found {len(wheels)}")
    return hashlib.sha256(wheels[0].read_bytes()).hexdigest()


def zip_fingerprint(path: Path) -> dict:
    contents = path.read_bytes()
    with ZipFile(path) as wheel:
        members = []
        for info in wheel.infolist():
            name_length, extra_length = unpack_from("<HH", contents, info.header_offset + 26)
            start = info.header_offset + 30 + name_length + extra_length
            compressed = contents[start:start + info.compress_size]
            members.append({"name": info.filename, "date_time": info.date_time, "create_system": info.create_system,
                            "external_attr": info.external_attr, "flags": info.flag_bits, "method": info.compress_type,
                            "size": info.file_size, "compressed_size": info.compress_size, "extra": info.extra.hex(),
                            "sha256": hashlib.sha256(wheel.read(info)).hexdigest(),
                            "compressed_sha256": hashlib.sha256(compressed).hexdigest()})
        return {"comment": wheel.comment.hex(), "members": members}


def main() -> None:
    parser = ArgumentParser(description="Reproduce the owned static wheel fixture without installing it")
    parser.add_argument("--zip-fingerprint", action="store_true")
    args = parser.parse_args()
    fixture = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="mona-rebuild-") as directory:
        root = Path(directory)
        publisher = build_wheel(fixture, root / "publisher", seed=19)
        witness = build_wheel(fixture, root / "witness", seed=37)
        alternate = build_wheel(fixture, root / "alternate", seed=59, alternate=True)
        details = zip_fingerprint(next((root / "publisher" / "dist").glob("*.whl"))) if args.zip_fingerprint else None

    result = {
        "scope": "same-host benign wheel fixture; no network or witness independence proof",
        "publisher_sha256": publisher,
        "witness_sha256": witness,
        "alternate_sha256": alternate,
        "rebuild_matches": publisher == witness,
        "alternate_differs": publisher != alternate,
    }
    if details is not None:
        result.update(python=sys.version.split()[0], zlib=zlib.ZLIB_RUNTIME_VERSION, zip=details)
    print(json.dumps(result, indent=2))
    if not (result["rebuild_matches"] and result["alternate_differs"]):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
