from __future__ import annotations

from importlib.metadata import PackageNotFoundError, entry_points, version
import os
from pathlib import Path
import platform
from shutil import which
import zlib

from packaging.version import Version

from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, MIN_SOURCE_EPOCH, PINNED_HATCHLING, PINNED_PYTHON, toolchain_id
from mona_subnet.protocol import ReleaseCore

from .models import InstallPlan
from .wheels import WheelMetadata


def _installed(package: str) -> str | None:
    try:
        return version(package)
    except PackageNotFoundError:
        return None


def diagnose(plan: InstallPlan | None, wheels: dict[str, WheelMetadata], sdk_major: int | None, *,
             core: ReleaseCore | None = None, pm2: Path | None = None, expected_epoch: int | None = None) -> dict:
    python, implementation = platform.python_version(), platform.python_implementation()
    target = f"{platform.system().lower()}-{platform.machine()}"
    libc, libc_version = platform.libc_ver()
    hatchling, pip = _installed("hatchling"), _installed("pip")
    local_toolchain = toolchain_id() if hatchling is not None else None
    raw_epoch = os.environ.get("SOURCE_DATE_EPOCH")
    epoch = (expected_epoch if expected_epoch is not None else FIXTURE_SOURCE_EPOCH) if raw_epoch is None else (
        int(raw_epoch) if 0 < len(raw_epoch) <= 12 and raw_epoch.isascii() and raw_epoch.isdecimal() else None)
    pm2_path = str(pm2) if pm2 is not None else which("pm2")
    pm2_available = bool(pm2_path and Path(pm2_path).is_file() and os.access(pm2_path, os.X_OK))
    node = which("node")
    if plan is not None:
        providers = sorted(package for package, wheel in wheels.items() if "btcli" in wheel.scripts)
        sdk_version = next((item.target.version for item in plan.artifacts if item.target.package == "bittensor"), None)
    else:
        providers = sorted({entry.dist.name for entry in entry_points(group="console_scripts", name="btcli")
                            if entry.dist is not None})
        sdk_version = _installed("bittensor")
    sdk = Version(sdk_version) if sdk_version is not None else None
    issues = []

    def check(passed: bool, code: str, remediation: str) -> None:
        if not passed:
            issues.append({"code": code, "remediation": remediation})

    check((implementation, python) == ("CPython", PINNED_PYTHON), "PYTHON_VERSION_MISMATCH",
          f"Create and activate a fresh virtualenv with CPython {PINNED_PYTHON}.")
    check(target == "linux-x86_64" and (core is None or target == core.target.platform), "PLATFORM_MISMATCH",
          "Run Mona on the signed Linux x86-64 target.")
    check(libc == "glibc" and Version(libc_version) >= Version("2.34"), "GLIBC_MISMATCH",
          "Use a Linux host with glibc 2.34 or newer; musl is not supported.")
    check(hatchling == PINNED_HATCHLING, "HATCHLING_VERSION_MISMATCH",
          "Install the hash-locked requirements-dev.txt in the trusted virtualenv.")
    check(core is None or local_toolchain == core.toolchain, "TOOLCHAIN_MISMATCH",
          "Use the exact approved interpreter binary, glibc, zlib and Hatchling build for this round.")
    check(epoch is not None and MIN_SOURCE_EPOCH <= epoch <= 4354819198 and
          (expected_epoch is None or epoch == expected_epoch), "SOURCE_DATE_EPOCH_MISMATCH",
          "Use the round manifest's SOURCE_DATE_EPOCH (UTC Unix seconds in the ZIP timestamp range).")
    check(pip is not None, "PIP_UNAVAILABLE", "Create a trusted virtualenv with python -m venv or run python -m ensurepip.")
    check(pm2_available and node is not None, "PM2_UNAVAILABLE",
          "Install PM2 and Node.js; pass --pm2 /absolute/path/to/pm2 or set deployment.pm2.")
    check(len(providers) <= 1, "MULTIPLE_BTCLI_PROVIDERS", "Pin exactly one distribution exporting btcli.")
    check(sdk_major is None or (sdk is not None and sdk.major == sdk_major), "SDK_MAJOR_MISMATCH",
          f"Resolve a wheel for Bittensor SDK major {sdk_major}.")
    return {"python": python, "python_implementation": implementation, "platform": target,
            "libc": {"name": libc, "version": libc_version}, "hatchling": hatchling,
            "zlib": zlib.ZLIB_RUNTIME_VERSION, "pip": pip, "pm2": pm2_path, "node": node,
            "source_date_epoch": epoch, "source_date_epoch_source": "environment" if raw_epoch is not None else
            "manifest" if expected_epoch is not None else "fixture-default", "toolchain_id": local_toolchain,
            "expected_toolchain_id": core.toolchain if core else None, "sdk_version": str(sdk) if sdk else None,
            "expected_sdk_major": sdk_major, "btcli_providers": providers, "issues": issues}
