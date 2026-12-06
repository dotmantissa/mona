from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from shutil import which

import pytest

from mona import cli, doctor
from mona_subnet.build_runner import FIXTURE_SOURCE_EPOCH, RECIPE, BuildSpec, SourceFile, isolated_build, toolchain_id
from mona_subnet.wire import ProtocolError


def test_runtime_preflight_reports_and_refuses_drift(tmp_path, monkeypatch, capsys):
    pm2 = tmp_path / "pm2"
    pm2.touch(mode=0o700)
    monkeypatch.setattr(doctor, "which", lambda name: "/usr/bin/node" if name == "node" else which(name))
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    args = ["doctor", "--pm2", str(pm2)]
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["source_date_epoch"] == FIXTURE_SOURCE_EPOCH
    monkeypatch.setattr(doctor.platform, "python_version", lambda: "3.12.3")
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "NaN")
    assert cli.main(args) == 10
    receipt = json.loads(capsys.readouterr().out)
    assert {issue["code"] for issue in receipt["issues"]} == {"PYTHON_VERSION_MISMATCH", "SOURCE_DATE_EPOCH_MISMATCH"}
    assert all(issue["remediation"] for issue in receipt["issues"])
    assert cli.main([*args, "--profile", "ops.toml"]) == 2


def test_witness_refuses_wrong_toolchain_before_copy(actors, tmp_path, monkeypatch):
    spec = BuildSpec((SourceFile("pyproject.toml", sha256(b"fixture").hexdigest()),), FIXTURE_SOURCE_EPOCH)
    core = replace(actors.trust.core, source_bundle=spec.source_bundle, recipe=RECIPE,
                   toolchain=toolchain_id(), build_inputs=spec.build_inputs)
    monkeypatch.setattr(doctor.platform, "python_version", lambda: "3.12.3")
    with pytest.raises(ProtocolError, match="TOOLCHAIN_MISMATCH"):
        isolated_build(spec, core, Path("missing-source"), tmp_path, timeout=10)
    assert not list(tmp_path.iterdir())
