from dataclasses import replace
from pathlib import Path
import runpy

import pytest

from mona.models import Artifact, InstallPlan
from mona.wheels import inspect_plan, stage, staged_paths, wheel_paths
from mona_subnet.protocol import WheelTarget
from mona_subnet.wire import ProtocolError

from conftest import ORIGINAL, hashed


@pytest.fixture
def proof_wheel(tmp_path):
    fixture = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof"
    build = runpy.run_path(str(fixture / "prove.py"))["build_wheel"]
    source = tmp_path / "source"
    assert build(fixture, source, seed=19) == ORIGINAL
    filename = next((source / "dist").glob("*.whl")).name
    target = WheelTarget("mona-release-fixture", "0.1.0", filename, "linux-x86_64")
    plan = InstallPlan(1, target.package, (Artifact("private", target, ORIGINAL),), "mona_release_fixture", hashed("adapter"))
    return plan, source / "dist"


def test_hash_locked_staging_installs_only_inspected_wheel(proof_wheel, tmp_path):
    plan, source = proof_wheel
    releases = tmp_path / "releases"
    releases.mkdir()
    release = stage(plan, source, releases)
    assert inspect_plan(plan, staged_paths(plan, release))[plan.application].requirements == ()
    assert (release / "venv/lib/python3.12/site-packages/mona_release_fixture/__init__.py").is_file()
    assert not (release / "venv/bin/pip").exists()


def test_wheel_hash_failure_has_no_staged_release(proof_wheel, tmp_path):
    plan, source = proof_wheel
    path = wheel_paths(plan, source)[plan.application]
    with path.open("ab") as wheel:
        wheel.write(b"different bytes")
    releases = tmp_path / "releases"
    releases.mkdir()
    with pytest.raises(ProtocolError, match="WHEEL_DIGEST_MISMATCH"):
        stage(plan, source, releases)
    assert list(releases.iterdir()) == []


def test_lock_rejects_duplicate_pins_and_binds_entrypoint(proof_wheel):
    plan, _ = proof_wheel
    with pytest.raises(ProtocolError, match="INVALID_LOCK_CLOSURE"):
        replace(plan, artifacts=(plan.app, plan.app))
    assert plan.id != replace(plan, entrypoint="another.module").id
