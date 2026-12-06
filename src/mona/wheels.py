from __future__ import annotations

from collections.abc import Mapping
from configparser import ConfigParser, Error as ConfigError
from dataclasses import dataclass
from email import policy
from email.parser import BytesParser
from importlib import metadata
from pathlib import Path, PurePosixPath
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from mona_subnet.wire import ProtocolError, require

from .models import Artifact, InstallPlan

MAX_WHEEL_BYTES = 128 * 1024 * 1024
MAX_UNPACKED_BYTES = 512 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class WheelMetadata:
    requirements: tuple[Requirement, ...]
    scripts: frozenset[str]


def _open_wheel(path: Path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    wheel = os.fdopen(descriptor, "rb")
    try:
        info = os.fstat(wheel.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= MAX_WHEEL_BYTES, "INVALID_WHEEL_SIZE_OR_TYPE")
        return wheel
    except BaseException:
        wheel.close()
        raise


def wheel_sha256(path: Path) -> str:
    with _open_wheel(path) as wheel:
        return hashlib.file_digest(wheel, "sha256").hexdigest()


def _inspect(path: Path, artifact: Artifact) -> WheelMetadata:
    try:
        with _open_wheel(path) as wheel:
            require(hashlib.file_digest(wheel, "sha256").hexdigest() == artifact.sha256, "WHEEL_DIGEST_MISMATCH")
            with zipfile.ZipFile(wheel) as archive:
                files = archive.infolist()
                require(len(files) <= 30_000 and sum(item.file_size for item in files) <= MAX_UNPACKED_BYTES,
                        "WHEEL_EXPANSION_LIMIT")
                require(len({item.filename for item in files}) == len(files), "DUPLICATE_WHEEL_MEMBER")
                for item in files:
                    name = PurePosixPath(item.filename)
                    require(not name.is_absolute() and ".." not in name.parts and "\\" not in item.filename
                            and not stat.S_ISLNK(item.external_attr >> 16), "INVALID_WHEEL_MEMBER")
                    require(name.suffix.casefold() != ".pth" and name.name not in {"sitecustomize.py", "usercustomize.py"},
                            "UNSUPPORTED_STARTUP_HOOK")
                target = artifact.target
                _, _, _, tags = parse_wheel_filename(target.filename)
                require(not tags.isdisjoint(sys_tags()), "UNSUPPORTED_PYTHON_WHEEL")
                roots = {PurePosixPath(item.filename).parts[0] for item in files if PurePosixPath(item.filename).parts}
                dist_info = f"{target.package.replace('-', '_')}-{target.version}.dist-info"
                require({root for root in roots if root.endswith(".dist-info")} == {dist_info}, "INVALID_DIST_INFO")
                def read(name: str) -> bytes:
                    item = archive.getinfo(f"{dist_info}/{name}")
                    require(item.file_size <= 512 * 1024, "WHEEL_METADATA_LIMIT")
                    return archive.read(item)

                headers = BytesParser(policy=policy.default).parsebytes(read("METADATA"), headersonly=True)
                require(len(headers.get_all("Name", [])) == len(headers.get_all("Version", [])) == 1,
                        "INVALID_WHEEL_METADATA")
                require(canonicalize_name(headers["Name"]) == target.package
                        and Version(headers["Version"]) == Version(target.version), "WHEEL_METADATA_MISMATCH")
                if python := headers.get("Requires-Python"):
                    require(SpecifierSet(python).contains(".".join(map(str, sys.version_info[:3]))), "WRONG_PYTHON_VERSION")
                wheel_headers = BytesParser(policy=policy.default).parsebytes(read("WHEEL"), headersonly=True)
                require(wheel_headers.get_all("Root-Is-Purelib") == ["true"], "UNSUPPORTED_NATIVE_WHEEL")
                requirements = tuple(Requirement(item) for item in headers.get_all("Requires-Dist", []))
                scripts = frozenset()
                if f"{dist_info}/entry_points.txt" in archive.namelist():
                    entries = ConfigParser(interpolation=None)
                    entries.optionxform = str
                    entries.read_string(read("entry_points.txt").decode())
                    scripts = frozenset(entries["console_scripts"]) if entries.has_section("console_scripts") else frozenset()
                return WheelMetadata(requirements, scripts)
    except FileNotFoundError as error:
        raise ProtocolError("WHEEL_UNAVAILABLE") from error
    except (zipfile.BadZipFile, KeyError, InvalidVersion, InvalidSpecifier, InvalidRequirement, UnicodeError,
            ConfigError) as error:
        raise ProtocolError("INVALID_WHEEL_METADATA") from error
    except OSError as error:
        raise ProtocolError("WHEEL_READ_FAILED") from error


def inspect_plan(plan: InstallPlan, paths: Mapping[str, Path]) -> dict[str, WheelMetadata]:
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and sys.version_info[:2] == (3, 12),
            "UNSUPPORTED_VERIFIER_TARGET")
    by_name = {artifact.target.package: artifact for artifact in plan.artifacts}
    inspected = {name: _inspect(paths[name], artifact) for name, artifact in by_name.items()}
    visited: set[str] = set()
    pending = [plan.application]
    while pending:
        name = pending.pop()
        if name in visited:
            continue
        visited.add(name)
        for dependency in inspected[name].requirements:
            require(dependency.url is None and not dependency.extras and dependency.marker is None,
                    "UNSUPPORTED_DEPENDENCY_CONSTRAINT")
            package = canonicalize_name(dependency.name)
            require(package in by_name and dependency.specifier.contains(by_name[package].target.version, prereleases=True),
                    "INCOMPLETE_DEPENDENCY_CLOSURE")
            pending.append(package)
    require(visited == by_name.keys(), "UNREACHABLE_LOCK_ENTRY")
    return inspected


def wheel_paths(plan: InstallPlan, source: Path) -> dict[str, Path]:
    return {item.target.package: source / item.target.filename for item in plan.artifacts}


def _copy_exact(source: Path, destination: Path, artifact: Artifact) -> None:
    hasher = hashlib.sha256()
    count = 0
    with _open_wheel(source) as incoming, destination.open("xb") as output:
        while block := incoming.read(1024 * 1024):
            count += len(block)
            require(count <= MAX_WHEEL_BYTES, "WHEEL_SIZE_LIMIT")
            hasher.update(block)
            output.write(block)
        require(hasher.hexdigest() == artifact.sha256, "WHEEL_DIGEST_MISMATCH")
        output.flush()
        os.fsync(output.fileno())
    destination.chmod(0o400)


def staged_paths(plan: InstallPlan, release: Path) -> dict[str, Path]:
    return {item.target.package: release / "artifacts" / item.sha256 / item.target.filename for item in plan.artifacts}


def stage(plan: InstallPlan, source: Path, releases: Path) -> Path:
    work = Path(tempfile.mkdtemp(prefix="release-", dir=releases))
    try:
        paths = staged_paths(plan, work)
        for artifact in plan.artifacts:
            destination = paths[artifact.target.package]
            destination.parent.mkdir(parents=True, exist_ok=True)
            _copy_exact(source / artifact.target.filename, destination, artifact)
        inspect_plan(plan, paths)
        requirements = work / "requirements.txt"
        requirements.write_text("".join(f"{paths[item.target.package].as_uri()} --hash=sha256:{item.sha256}\n"
                                        for item in plan.artifacts), encoding="ascii")
        environment = {"PATH": os.defpath, "HOME": str(work), "PIP_CONFIG_FILE": os.devnull, "LC_ALL": "C.UTF-8"}
        def run(arguments: list[str]) -> None:
            try:
                subprocess.run([sys.executable, "-I", *arguments], cwd=work, env=environment, check=True,
                               capture_output=True, timeout=120)
            except (subprocess.SubprocessError, OSError) as error:
                raise ProtocolError("OFFLINE_INSTALL_FAILED") from error

        run(["-m", "venv", "--without-pip", "venv"])
        run(["-m", "pip", "--isolated", "--python", "venv/bin/python", "install", "--no-index", "--only-binary=:all:",
             "--no-deps", "--require-hashes", "--no-compile", "-r", str(requirements)])
        installed = {canonicalize_name(package.metadata["Name"]): Version(package.version)
                     for package in metadata.distributions(path=[str(work / "venv/lib/python3.12/site-packages")])}
        expected = {item.target.package: Version(item.target.version) for item in plan.artifacts}
        require(installed == expected, "INSTALLED_CLOSURE_MISMATCH")
        requirements.unlink()
        return work
    except BaseException:
        shutil.rmtree(work)
        raise
