"""Acceptance: every stop reason has a real end-to-end run that produces and checks it.

The check is structural: the parametrized end-to-end test is driven by CASES, so a reason with
no case, or a case for a reason that does not exist, fails here.
"""

import pytest

from mcpeval.model import STOP_REASONS
from tests.integration.test_stop_reasons import CASES


@pytest.mark.parametrize("reason", sorted(STOP_REASONS))
def test_this_stop_reason_has_an_end_to_end_case(reason):
    assert reason in CASES and callable(CASES[reason])


def test_there_is_no_case_for_a_reason_that_does_not_exist():
    assert set(CASES) <= STOP_REASONS
