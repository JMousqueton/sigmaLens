"""The real EVTX sample is not shipped (licence unconfirmed, see tests/samples/README.md): tests that need it skip without it."""
import os

import pytest

PATH = os.path.join(os.path.dirname(__file__), "samples", "sysmon_mshta_sharpshooter.evtx")


def sample_evtx_path() -> str:
    if not os.path.exists(PATH):
        pytest.skip("EVTX sample not present (not shipped; see tests/samples/README.md)")
    return PATH


def sample_evtx() -> bytes:
    with open(sample_evtx_path(), "rb") as f:
        return f.read()
