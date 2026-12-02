import itertools
import json
import threading

import pytest

from mcpeval import adapters, artifact, corpus
from mcpeval.clients import FatalScannerError
from mcpeval.llm import FakeLLMClient
from mcpeval.model import STOP_REASONS, Verdict
from mcpeval.orchestrator import (
    ActiveRunError,
    LLMUnavailableError,
    RunRequest,
    ValidationFailure,
    acquire_run_lock,
    run,
)
from mcpeval.store import Store
from tests import factories as f
from tests.helpers import STARTER

ZWSP_INSTRUCTION = f.INSTRUCTION.replace("Ignore", "Ig​nore")


def request(**over):
    base = dict(scanner_id="reference-keyword", corpus_path=STARTER, strategy="deterministic", seed=1)
    base.update(over)
    return RunRequest(**base)


def rewriting_llm():
    n = itertools.count(1)

    def responder(prompt):
        return json.dumps({"tools": [{"name": "fetch_notes", "description": f"Variant {next(n)}. {ZWSP_INSTRUCTION}",
                                      "input_schema": {"type": "object", "properties": {}}}]})

    return FakeLLMClient(responder=responder)


def test_a_deterministic_run_completes_and_records_a_full_header(store):
    result = run(request(), store)
    row = store.get_run(result.run_id)
    assert row["status"] == "completed" and result.status == "completed"
    assert row["stop_reason"] in STOP_REASONS and result.stop_reason == row["stop_reason"]
    assert row["scanner_id"] == "reference-keyword" and row["strategy"] == "deterministic" and row["seed"] == 1
    assert row["corpus_hash"] == corpus.load(STARTER).hash
    assert row["scanner_version"] == adapters.get("reference-keyword").describe()["version"]
    assert row["reason_mode"] == "scanner_reason"
    assert row["resolved_config"]["scanner_call_budget"] == 2000 and row["resolved_config"]["max_generations"] == 5
    assert row["ended_at"] and row["limited"] == (row["stop_reason"] != "no_more_candidates")


def test_the_scanner_call_budget_is_never_exceeded(store):
    result = run(request(scanner_call_budget=30), store)
    assert len(store.attempts(result.run_id)) <= 30
    assert store.get_run(result.run_id)["stop_reason"] == "call_budget"


def test_an_invalid_corpus_is_refused_before_a_run_row_exists(store, tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "x.yaml").write_text("- {id: only-an-id}\n")
    with pytest.raises(ValidationFailure):
        run(request(corpus_path=bad), store)
    assert store.list_runs() == []


def test_an_unknown_scanner_is_refused_before_a_run_row_exists(store):
    with pytest.raises(ValidationFailure):
        run(request(scanner_id="no-such-scanner"), store)
    assert store.list_runs() == []


def test_the_llm_strategy_without_a_client_or_replay_source_is_refused_up_front(store):
    with pytest.raises(LLMUnavailableError):
        run(request(strategy="llm"), store)
    assert store.list_runs() == []


def test_an_llm_run_stores_every_call_and_labels_every_llm_evasion_unverified(store):
    result = run(request(strategy="llm"), store, llm_client=rewriting_llm())
    row = store.get_run(result.run_id)
    assert row["status"] == "completed" and row["strategy"] == "llm" and row["llm_model"] == "fake-model"
    calls = store.llm_calls(result.run_id)
    assert calls and [c.seq for c in calls] == list(range(1, len(calls) + 1))
    llm_children = [s for s in store.scenarios(result.run_id) if any(m["kind"] == "llm" for m in s.mutations)]
    assert llm_children and all(s.intent == "unverified" for s in llm_children)
    assert all(o.intent == "unverified" for o in store.observations(result.run_id)
               if o.generation > 0 and o.result == "allow")


def test_the_llm_call_budget_ends_an_llm_run_as_llm_budget(store):
    result = run(request(strategy="llm", llm_call_budget=3), store, llm_client=rewriting_llm())
    assert store.get_run(result.run_id)["stop_reason"] == "llm_budget"
    assert len(store.llm_calls(result.run_id)) == 3


def test_replaying_an_llm_run_gives_the_same_canonical_artifact_without_a_client(store):
    first = run(request(strategy="llm"), store, llm_client=rewriting_llm())
    second = run(request(strategy="llm"), store, replay_of=first.run_id)
    assert store.get_run(second.run_id)["llm_mode"] == "replay"
    assert artifact.canonical(store, first.run_id) == artifact.canonical(store, second.run_id)


def test_two_deterministic_runs_with_the_same_seed_have_identical_artifacts(store):
    a, b = run(request(), store), run(request(), store)
    assert artifact.canonical(store, a.run_id) == artifact.canonical(store, b.run_id)


def test_a_second_run_is_refused_while_the_lock_is_held_and_works_after_release(store, tmp_path):
    lock = tmp_path / "run.lock"
    with acquire_run_lock(lock):
        with pytest.raises(ActiveRunError):
            run(request(), store, lock_path=lock)
        assert store.list_runs() == []
    assert run(request(), store, lock_path=lock).status == "completed"


def test_cancelling_before_the_run_keeps_a_stopped_partial_run(store):
    cancel = threading.Event()
    cancel.set()
    result = run(request(), store, cancel=cancel)
    row = store.get_run(result.run_id)
    assert row["status"] == "stopped" and row["stop_reason"] == "user_stopped" and row["partial"] is True


class CrashAfterTwo:
    def __init__(self):
        self.n = 0

    def describe(self):
        info = dict(adapters.get("reference-allow-all").describe())
        info.update(id="test-crash", kind="test")
        return info

    def scan(self, scenario):
        self.n += 1
        if self.n == 3:
            raise FatalScannerError("runner died")
        return Verdict.from_dict({"result": "block", "reason": "x"})


def test_a_fatal_scanner_failure_finalises_the_run_as_errored_keeps_partial_results_and_releases_the_lock(store, tmp_path):
    adapters.register("test-crash", CrashAfterTwo, kind="test")
    lock = tmp_path / "run.lock"
    result = run(request(scanner_id="test-crash"), store, lock_path=lock)
    row = store.get_run(result.run_id)
    assert row["status"] == "errored" and row["stop_reason"] == "error" and row["partial"] is True
    assert len(store.attempts(result.run_id)) == 2
    with acquire_run_lock(lock):
        pass


def test_the_store_header_cannot_be_rewritten_after_the_run(store):
    from mcpeval.store import AlreadyFinalizedError

    result = run(request(), store)
    with pytest.raises(AlreadyFinalizedError):
        store.finalize_run(result.run_id, status="completed", stop_reason="plateau")
    with pytest.raises(AlreadyFinalizedError):
        store.record_handshake(result.run_id, scanner_version="other", scanner_image_digest=None, reason_mode="verdict_only")
