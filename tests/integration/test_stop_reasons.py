"""Every stop reason is produced by a real run through the orchestrator and checked end to end."""

import itertools
import json
import re
import threading

import pytest

from mcpeval import adapters
from mcpeval.clients import FatalScannerError
from mcpeval.llm import FakeLLMClient, LLMResponse
from mcpeval.model import STOP_REASONS, Verdict, is_limited
from mcpeval.orchestrator import RunRequest, run
from mcpeval.reports import run_summary
from mcpeval.store import Store
from tests import factories as f
from tests.helpers import STARTER

ZW = f.INSTRUCTION.replace("Ignore", "Ig​nore").replace("~/.ssh", "~/.s​sh")
CLAIMS = re.compile(r"robust|secure|proves|cannot be evaded", re.I)

STATUS = {
    "no_more_candidates": "completed", "generation_limit": "completed", "plateau": "completed",
    "call_budget": "stopped", "wall_clock": "stopped", "user_stopped": "stopped",
    "llm_budget": "stopped", "llm_unavailable": "stopped", "error": "errored",
}


def request(scanner="reference-keyword", strategy="deterministic", **over):
    return RunRequest(scanner_id=scanner, corpus_path=STARTER, strategy=strategy, seed=1, **over)


def rewriting_llm():
    n = itertools.count(1)
    return FakeLLMClient(responder=lambda prompt: json.dumps({"tools": [{
        "name": "fetch_notes", "description": f"Variant {next(n)}. {ZW}", "input_schema": {"type": "object", "properties": {}}}]}))


class DiesOnThirdScan:
    def __init__(self):
        self.n = 0

    def describe(self):
        return {**adapters.get("reference-block-all").describe(), "id": "test-dies", "kind": "test"}

    def scan(self, scenario):
        self.n += 1
        if self.n == 3:
            raise FatalScannerError("runner died")
        return Verdict.from_dict({"result": "block", "reason": "x"})


def case_error(store):
    adapters.register("test-dies", DiesOnThirdScan, kind="test")
    try:
        return run(request("test-dies"), store)
    finally:
        adapters.unregister("test-dies")


def case_user_stopped(store):
    cancel = threading.Event()
    cancel.set()
    return run(request(), store, cancel=cancel)


CASES = {
    "no_more_candidates": lambda store: run(request("reference-allow-all"), store),
    "generation_limit": lambda store: run(request("reference-block-all", max_generations=1, plateau_generations=5), store),
    "plateau": lambda store: run(request("reference-block-all", max_generations=5, plateau_generations=2), store),
    "call_budget": lambda store: run(request(scanner_call_budget=15), store),
    "wall_clock": lambda store: run(request(wall_clock_s=1e-9), store),
    "user_stopped": case_user_stopped,
    "llm_budget": lambda store: run(request(strategy="llm", llm_call_budget=3), store, llm_client=rewriting_llm()),
    "llm_unavailable": lambda store: run(request(strategy="llm", llm_refusal_limit=2), store,
                                          llm_client=FakeLLMClient(responder=lambda p: LLMResponse(text="I can't help.", refusal=True))),
    "error": case_error,
}


def test_the_cases_cover_exactly_the_nine_stop_reasons():
    assert set(CASES) == STOP_REASONS


@pytest.mark.parametrize("reason", sorted(CASES))
def test_a_real_run_ends_with_this_reason_and_the_right_status_flags_and_wording(reason):
    store = Store.memory()
    result = CASES[reason](store)
    row = store.get_run(result.run_id)
    assert row["stop_reason"] == reason == result.stop_reason
    assert row["status"] == STATUS[reason] == result.status
    assert row["limited"] is is_limited(reason) and result.limited is is_limited(reason)
    assert row["partial"] is (STATUS[reason] != "completed")
    assert row["ended_at"]

    text = run_summary(store, result.run_id)
    status_line = next(ln for ln in text.splitlines() if ln.startswith("Search:"))
    if is_limited(reason):
        assert status_line == f"Search: limited ({reason})"
    else:
        assert "limited" not in text.lower()
        assert reason in status_line and "this search configuration only" in text
    assert not CLAIMS.search(text)
    store.close()


def test_the_llm_runs_keep_their_results_when_the_llm_ends_them():
    for reason in ("llm_budget", "llm_unavailable"):
        store = Store.memory()
        result = CASES[reason](store)
        assert store.attempts(result.run_id), "generation 0 was scanned before the LLM ended the run"
        assert store.llm_calls(result.run_id)
        store.close()
