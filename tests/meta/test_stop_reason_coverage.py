"""Acceptance: every stop reason has a test that asserts it."""

import pytest

from mcpeval.model import STOP_REASONS
from tests.helpers import ROOT

TEST_FILES = [
    "tests/unit/test_loop.py",
    "tests/unit/test_llm.py",
    "tests/integration/test_orchestrator.py",
]


@pytest.mark.parametrize("reason", sorted(STOP_REASONS))
def test_a_test_asserts_this_stop_reason(reason):
    source = "\n".join((ROOT / p).read_text() for p in TEST_FILES)
    assert f'"{reason}"' in source, f"no test asserts stop reason {reason!r}"
