import json
from pathlib import Path
import platform
import subprocess
import sys

from conftest import ALTERNATE, ORIGINAL
from mona_subnet.build_runner import PINNED_PYTHON


def test_owned_fixture_produces_the_digests_used_by_the_protocol_tests():
    assert platform.python_version() == PINNED_PYTHON, (
        f"Byte fixtures require CPython {PINNED_PYTHON}; recreate the venv before running the tests."
    )
    proof = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof" / "prove.py"
    result = subprocess.run([sys.executable, str(proof)], capture_output=True, text=True, timeout=100, check=True)
    receipt = json.loads(result.stdout)
    assert receipt["publisher_sha256"] == receipt["witness_sha256"] == ORIGINAL
    assert receipt["alternate_sha256"] == ALTERNATE != ORIGINAL
