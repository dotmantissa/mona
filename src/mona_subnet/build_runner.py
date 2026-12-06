from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import file_digest, sha256
from importlib.metadata import PackageNotFoundError, version
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import sysconfig
import tomllib
import zlib

from .protocol import ReleaseCore
from .wire import ProtocolError, digest, framed_hash, require, timestamp


MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_WHEEL_BYTES = 128 * 1024 * 1024
PINNED_PYTHON = "3.12.12"
PINNED_HATCHLING = "1.27.0"
FIXTURE_SOURCE_EPOCH = 1767225600
MIN_SOURCE_EPOCH = 315532800
BUILD_PACKAGES = ("hatchling", "packaging", "pathspec", "pluggy", "trove-classifiers")
BUILD_CODE = """import resource, sys
resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
resource.setrlimit(resource.RLIMIT_AS, (1073741824, 1073741824))
resource.setrlimit(resource.RLIMIT_FSIZE, (134217728, 134217728))
sys.path.insert(0, '/deps')
from hatchling.build import build_wheel
build_wheel('/out')
"""
RECIPE = framed_hash("wheel-build-recipe", {"runner": "mona-bwrap-static-hatchling-v1", "code": BUILD_CODE})


@dataclass(frozen=True, slots=True, order=True)
class SourceFile:
    path: str
    sha256: str

    def __post_init__(self) -> None:
        path = PurePosixPath(self.path)
        require(not path.is_absolute() and bool(path.parts) and path.as_posix() == self.path
                and all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", part) for part in path.parts),
                "UNSAFE_SOURCE_PATH")
        digest(self.sha256)


@dataclass(frozen=True, slots=True)
class BuildSpec:
    files: tuple[SourceFile, ...]
    source_date_epoch: int

    def __post_init__(self) -> None:
        paths = tuple(item.path for item in self.files)
        require(0 < len(paths) <= 1024 and paths == tuple(sorted(set(paths))) and "pyproject.toml" in paths,
                "INVALID_SOURCE_MANIFEST")
        timestamp(self.source_date_epoch)
        require(self.source_date_epoch >= MIN_SOURCE_EPOCH, "INVALID_SOURCE_DATE_EPOCH")

    @property
    def source_bundle(self) -> str:
        return framed_hash("wheel-build-source", [asdict(item) for item in self.files])

    @property
    def build_inputs(self) -> str:
        return framed_hash("wheel-build-inputs", {"source_date_epoch": self.source_date_epoch,
                           "packages": {name: version(name) for name in BUILD_PACKAGES}})


def _hash(path: Path) -> str:
    with path.open("rb") as handle:
        return file_digest(handle, "sha256").hexdigest()


def toolchain_identity() -> dict:
    return {"python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
            "hatchling": version("hatchling"), "target": f"{platform.system()}-{platform.machine()}",
            "glibc": platform.libc_ver(), "interpreter_sha256": _hash(Path(sys._base_executable))}


def toolchain_id() -> str:
    return framed_hash("wheel-build-toolchain", toolchain_identity())


def _copy_source(spec: BuildSpec, source: Path, destination: Path) -> None:
    remaining = MAX_SOURCE_BYTES
    for item in spec.files:
        approved = source / item.path
        require(approved.resolve() == approved and approved.is_file(), "UNSAFE_SOURCE_PATH")
        descriptor = os.open(approved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            require(stat.S_ISREG(os.fstat(handle.fileno()).st_mode), "UNSAFE_SOURCE_PATH")
            contents = handle.read(remaining + 1)
        remaining -= len(contents)
        require(remaining >= 0, "SOURCE_BUNDLE_TOO_LARGE")
        require(sha256(contents).hexdigest() == item.sha256, "SOURCE_FILE_DIGEST_MISMATCH")
        target = destination / item.path
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        target.write_bytes(contents)


def _check_static_project(spec: BuildSpec, approved: Path) -> None:
    try:
        with (approved / "pyproject.toml").open("rb") as handle:
            config = tomllib.load(handle)
        project = config["project"]
        wheel = config["tool"]["hatch"]["build"]["targets"]["wheel"]
        packages = wheel["packages"]
        require(set(config) == {"build-system", "project", "tool"}
                and config["build-system"] == {"requires": ["hatchling==1.27.0"], "build-backend": "hatchling.build"}
                and {"name", "version"} <= project.keys() <= {"name", "version", "requires-python"}
                and all(type(value) is str for value in project.values())
                and type(packages) is list and 0 < len(packages) <= 32
                and all(type(package) is str and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", package) for package in packages)
                and config["tool"] == {"hatch": {"build": {"targets": {"wheel": {"packages": packages}}}}},
                "UNSUPPORTED_BUILD_CONFIGURATION")
        paths = [PurePosixPath(item.path) for item in spec.files if item.path != "pyproject.toml"]
        require({path.parts[0] for path in paths} == set(packages)
                and all(len(path.parts) >= 2 and path.suffix == ".py" for path in paths),
                "UNSUPPORTED_BUILD_CONFIGURATION")
    except (KeyError, TypeError, AttributeError, ValueError, UnicodeError) as error:
        raise ProtocolError("UNSUPPORTED_BUILD_CONFIGURATION") from error


def isolated_build(spec: BuildSpec, core: ReleaseCore, source: Path, workspace: Path,
                   *, timeout: float, bubblewrap: Path = Path("/usr/bin/bwrap")) -> Path:
    require(spec.source_bundle == core.source_bundle and RECIPE == core.recipe, "UNAPPROVED_BUILD_INPUTS")
    try:
        require(toolchain_id() == core.toolchain, "TOOLCHAIN_MISMATCH")
        require(spec.build_inputs == core.build_inputs, "UNAPPROVED_BUILD_INPUTS")
    except PackageNotFoundError as error:
        raise ProtocolError("TOOLCHAIN_MISMATCH") from error
    require(core.target.platform == f"{platform.system().lower()}-{platform.machine()}" and 0 < timeout <= 90,
            "UNSUPPORTED_BUILD_TARGET_OR_TIMEOUT")
    require(bubblewrap.is_absolute(), "ISOLATION_EXECUTABLE_MUST_BE_ABSOLUTE")
    runtime = Path(sys.base_prefix).resolve()
    executable = Path(sys._base_executable).resolve().relative_to(runtime)
    dependencies = Path(sysconfig.get_path("purelib")).resolve()
    approved = workspace / "source"
    output = workspace / "out"
    approved.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    _copy_source(spec, source.resolve(), approved)
    _check_static_project(spec, approved)
    command = [str(bubblewrap), "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
               "--ro-bind", str(runtime), "/runtime", "--ro-bind", str(dependencies), "/deps",
               "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64",
               "--ro-bind-try", "/usr/lib", "/usr/lib", "--ro-bind", str(approved), "/source",
               "--bind", str(output), "/out", "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--clearenv",
               "--setenv", "HOME", "/tmp", "--setenv", "TZ", "UTC", "--setenv", "LC_ALL", "C",
               "--setenv", "SOURCE_DATE_EPOCH", str(spec.source_date_epoch), "--chdir", "/source",
               f"/runtime/{executable.as_posix()}", "-I", "-S", "-c", BUILD_CODE]
    try:
        subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=timeout, check=True, umask=0o022)
    except subprocess.TimeoutExpired as error:
        raise ProtocolError("ISOLATED_BUILD_TIMEOUT") from error
    except (OSError, subprocess.CalledProcessError) as error:
        raise ProtocolError("ISOLATED_BUILD_FAILED") from error
    wheel = output / core.target.filename
    require(not wheel.is_symlink() and wheel.is_file() and 0 < wheel.stat().st_size <= MAX_WHEEL_BYTES
            and set(output.iterdir()) == {wheel}, "UNEXPECTED_WHEEL_OUTPUT")
    return wheel
