import json
from pathlib import Path
import subprocess
import sys

from conftest import ALTERNATE, ORIGINAL


def test_owned_fixture_produces_the_digests_used_by_the_protocol_tests():
    proof = Path(__file__).resolve().parents[1] / "examples" / "rebuild-proof" / "prove.py"
    result = subprocess.run([sys.executable, str(proof)], capture_output=True, text=True, timeout=100, check=True)
    receipt = json.loads(result.stdout)
    assert receipt["publisher_sha256"] == receipt["witness_sha256"] == ORIGINAL
    assert receipt["alternate_sha256"] == ALTERNATE != ORIGINAL
