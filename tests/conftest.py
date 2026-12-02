"""Shared fixtures. The interface these tests pin is described in tests/README.md."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
NETGUARD = Path(__file__).resolve().parent / "_netguard"
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))


def _load_netguard():
    spec = importlib.util.spec_from_file_location("netguard_core", NETGUARD / "netguard_core.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="session", autouse=True)
def _no_external_network(tmp_path_factory):
    """Block non-loopback network use in this process and in every subprocess helpers.cli_env starts.

    Violations are logged to a file, so product code that catches the raised error still fails the session.
    """
    log = tmp_path_factory.mktemp("netguard") / "attempts.log"
    os.environ["MCPEVAL_NETGUARD_LOG"] = str(log)
    _load_netguard().install()
    yield
    attempts = log.read_text() if log.exists() else ""
    assert attempts == "", f"external network use during tests:\n{attempts}"


@pytest.fixture
def store():
    from mcpeval.store import Store

    s = Store.memory()
    yield s
    s.close()


@pytest.fixture
def store_path(tmp_path):
    return tmp_path / "runs.db"


@pytest.fixture
def register_adapter():
    """Register a test adapter for one test and always unregister it afterwards."""
    from mcpeval import adapters

    added = []

    def register(adapter_id, factory, kind="test"):
        adapters.register(adapter_id, factory, kind=kind)
        added.append(adapter_id)

    yield register
    for adapter_id in added:
        adapters.unregister(adapter_id)
