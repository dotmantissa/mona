from __future__ import annotations

from packaging.version import Version

from .models import InstallPlan
from .wheels import WheelMetadata


def diagnose(plan: InstallPlan, wheels: dict[str, WheelMetadata], sdk_major: int | None) -> dict:
    providers = sorted(package for package, wheel in wheels.items() if "btcli" in wheel.scripts)
    sdk = next((Version(item.target.version) for item in plan.artifacts if item.target.package == "bittensor"), None)
    issues = []
    if len(providers) > 1:
        issues.append({"code": "MULTIPLE_BTCLI_PROVIDERS", "remediation": "Pin exactly one distribution exporting btcli."})
    if sdk_major is not None and (sdk is None or sdk.major != sdk_major):
        issues.append({"code": "SDK_MAJOR_MISMATCH", "remediation": f"Resolve a wheel for Bittensor SDK major {sdk_major}."})
    return {"sdk_version": str(sdk) if sdk else None, "expected_sdk_major": sdk_major,
            "btcli_providers": providers, "issues": issues}
