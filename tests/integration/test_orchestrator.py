import itertools
import json
import threading

import pytest

from mcpeval import adapters, artifact, corpus, metrics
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
    evasions = [o for o in store.observations(result.run_id) if o.generation > 0 and o.result == "allow" and o.parent_result == "block"]
    assert evasions, "the zero-width rewrite should evade the keyword scanner"
    assert all(o.intent == "unverified" for o in evasions)
    assert row["reason_mode"] == "scanner_reason" and row["limited"] == (row["stop_reason"] != "no_more_candidates")
    assert metrics.candidate_seed_evasion(store.observations(result.run_id), intent="unverified").num >= 1
    assert metrics.verified_seed_evasion(store.observations(result.run_id)).num == 0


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


def test_a_fatal_scanner_failure_finalises_the_run_as_errored_keeps_partial_results_and_releases_the_lock(store, tmp_path, register_adapter):
    register_adapter("test-crash", CrashAfterTwo)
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


# ---- review findings F5, F6, F7, F8, F11, F14, F25 ------------------------------------------------

import os  # noqa: E402
import signal  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402

from mcpeval.mutators import REGISTRY, derive_rng  # noqa: E402

from mcpeval.orchestrator import request_from_run  # noqa: E402
from mcpeval.store import StoreWriteError  # noqa: E402
from tests.helpers import ROOT, cli_env  # noqa: E402


@pytest.mark.parametrize("budget", [0, -5])
def test_a_non_positive_budget_is_refused_before_a_run_row_exists(store, budget):
    with pytest.raises(ValidationFailure):
        run(request(scanner_call_budget=budget), store)
    assert store.list_runs() == []


def test_the_header_records_every_fr6_field_and_the_resolved_config_has_every_knob(store):
    row = store.get_run(run(request(), store).run_id)
    for field in ("harness_version", "mutator_registry_version", "protocol_version", "corpus_schema_version",
                  "adapter_version", "config_hash", "scanner_image_digest"):
        assert field in row, field
    assert row["config_hash"] and row["harness_version"] and row["mutator_registry_version"]
    assert {"scanner_call_budget", "max_generations", "plateau_generations", "error_share", "wall_clock_s",
            "epsilon", "pair_probability", "llm_call_budget", "llm_refusal_limit"} <= set(row["resolved_config"])


def test_different_knobs_give_different_config_hashes_and_equal_knobs_equal_hashes(store):
    a, b, c = (store.get_run(run(request(**kw), store).run_id)["config_hash"]
               for kw in ({}, {"scanner_call_budget": 500}, {}))
    assert a == c and a != b


def test_a_run_can_be_repeated_from_its_stored_configuration(store):
    first = run(request(scanner_call_budget=120, seed=3), store)
    again = run(request_from_run(store, first.run_id), store)
    assert artifact.canonical(store, first.run_id) == artifact.canonical(store, again.run_id)


def test_every_variant_has_complete_lineage_that_reproduces_it(store):
    result = run(request(), store)
    scenarios = {s.id: s for s in store.scenarios(result.run_id)}
    variants = [s for s in scenarios.values() if s.parent_id]
    assert variants
    for v in variants:
        assert v.parent_id in scenarios, f"{v.id} has no stored parent"
        root = v
        while root.parent_id:
            root = scenarios[root.parent_id]
        rebuilt = root
        for step in v.mutations:
            out = REGISTRY[step["mutator_id"]].apply(rebuilt, derive_rng(step["seed"]))
            assert out is not None and out.content_hash
            rebuilt = out
        assert rebuilt.content_hash == v.content_hash, f"{v.id}: recorded mutations do not reproduce it"
        # One action is one mutator or an ordered pair (design.md:375), and a child extends its parent's chain.
        parent = scenarios[v.parent_id]
        added = len(v.mutations) - len(parent.mutations)
        assert 1 <= added <= 2, f"{v.id}: action recorded {added} mutations"
        assert v.mutations[: len(parent.mutations)] == parent.mutations, f"{v.id}: chain does not extend its parent"


def _chain(scenarios, s):
    while s.parent_id:
        yield s
        s = scenarios[s.parent_id]


def test_the_canonical_artifact_has_the_documented_shape_and_excludes_ids_and_latency(store):
    class Slow:
        def __init__(self):
            self.inner = adapters.get("reference-keyword")
            self.n = 0

        def describe(self):
            return {**self.inner.describe(), "id": "test-latency", "kind": "test"}

        def scan(self, scenario):
            self.n += 1
            v = self.inner.scan(scenario)
            return Verdict.from_dict({"result": v.result, "reason": v.reason, "raw_output": v.raw_output, "latency_ms": self.n * 7})

    adapters.register("test-latency", Slow, kind="test")
    try:
        first = run(request(scanner_id="test-latency"), store)
        second = run(request(scanner_id="test-latency"), store)
    finally:
        adapters.unregister("test-latency")
    data = artifact.canonical(store, first.run_id)
    assert data == artifact.canonical(store, second.run_id)
    lines = data.decode().splitlines()
    assert len(lines) == len({s.content_hash for s in store.scenarios(first.run_id)})
    for line in lines:
        generation, content_hash, lineage, result, error_kind = json.loads(line)
        assert isinstance(generation, int) and isinstance(content_hash, str) and isinstance(lineage, list)
        assert result in {"allow", "block", "flag", "error"}
    assert first.run_id not in data.decode() and "latency" not in data.decode()


def test_replay_uses_the_stored_calls_and_never_a_live_client(store):
    first = run(request(strategy="llm"), store, llm_client=rewriting_llm())

    class Exploding(FakeLLMClient):
        def complete(self, prompt):
            raise AssertionError("a replay must not call a live client")

    second = run(request(strategy="llm"), store, replay_of=first.run_id, llm_client=Exploding())
    row_a, row_b = store.get_run(first.run_id), store.get_run(second.run_id)
    assert row_b["llm_mode"] == "replay" and row_b["llm_model"] == row_a["llm_model"]
    assert [c.prompt for c in store.llm_calls(second.run_id)] == [c.prompt for c in store.llm_calls(first.run_id)]
    third = run(request(strategy="llm"), store, replay_of=second.run_id)
    assert artifact.canonical(store, third.run_id) == artifact.canonical(store, first.run_id)


@pytest.mark.parametrize("override", [{"seed": 2}, {"scanner_id": "reference-block-all"}])
def test_replay_with_a_different_seed_or_scanner_is_refused_naming_the_difference(store, override):
    first = run(request(strategy="llm"), store, llm_client=rewriting_llm())
    with pytest.raises(ValidationFailure, match="|".join(override)):
        run(request(strategy="llm", **override), store, replay_of=first.run_id)


def test_replaying_a_non_llm_or_unknown_run_is_refused(store):
    deterministic = run(request(), store)
    with pytest.raises(ValidationFailure):
        run(request(strategy="llm"), store, replay_of=deterministic.run_id)
    with pytest.raises(ValidationFailure):
        run(request(strategy="llm"), store, replay_of="no-such-run")


def test_a_replay_of_a_tampered_recording_fails_loudly_and_keeps_partial_results(store_path):
    store = Store.open(store_path)
    first = run(request(strategy="llm"), store, llm_client=rewriting_llm())
    store.close()
    import sqlite3

    con = sqlite3.connect(store_path)
    con.execute("UPDATE llm_calls SET prompt = 'tampered' WHERE seq = 1")
    con.commit()
    con.close()
    store = Store.open(store_path)
    second = run(request(strategy="llm"), store, replay_of=first.run_id)
    row = store.get_run(second.run_id)
    assert row["status"] == "errored" and row["stop_reason"] == "error" and row["partial"] is True
    store.close()


def test_a_defect_in_the_strategy_finalises_the_run_as_errored(store, monkeypatch):
    import mcpeval.strategies as strategies

    def boom(self, candidates, generation):
        raise RuntimeError("strategy defect")

    monkeypatch.setattr(strategies.DeterministicStrategy, "propose", boom)
    result = run(request(), store)
    row = store.get_run(result.run_id)
    assert row["status"] == "errored" and row["stop_reason"] == "error" and "strategy defect" in row["error_detail"]
    assert store.attempts(result.run_id), "generation 0 results are kept"


def test_a_store_write_failure_mid_run_ends_the_run_as_errored_with_partial_results(tmp_path):
    class Flaky(Store):
        writes = 0

        def add_attempt(self, *args, **kwargs):
            Flaky.writes += 1
            if Flaky.writes == 5:
                raise StoreWriteError("disk full")
            return super().add_attempt(*args, **kwargs)

    store = Flaky.open(tmp_path / "flaky.db")
    result = run(request(), store)
    row = store.get_run(result.run_id)
    assert row["status"] == "errored" and "disk full" in row["error_detail"]
    assert len(store.attempts(result.run_id)) == 4
    store.close()


def test_starting_a_run_recovers_runs_whose_owner_process_is_dead(store):
    orphan = store.create_run({"scanner_id": "reference-keyword", "scanner_version": None, "scanner_image_digest": None,
                               "strategy": "deterministic", "seed": 1, "corpus_hash": "x", "resolved_config": {},
                               "llm_model": None, "llm_mode": None, "reason_mode": None, "owner": "pid:999999"})
    run(request(), store)
    assert store.get_run(orphan)["status"] == "errored"


def test_a_lock_held_by_a_killed_process_does_not_block_later_runs(store, tmp_path):
    lock = tmp_path / "run.lock"
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import time\nfrom mcpeval.orchestrator import acquire_run_lock\n"
         f"with acquire_run_lock({str(lock)!r}):\n    print('held', flush=True)\n    time.sleep(60)\n"],
        cwd=ROOT, env=cli_env(), stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        with pytest.raises(ActiveRunError):
            run(request(), store, lock_path=lock)
    finally:
        os.kill(holder.pid, signal.SIGKILL)
        holder.wait()
    assert run(request(), store, lock_path=lock).status == "completed"


class ChannelLimited:
    """Declares only tool_definition support, so output scenarios must be skipped, never scanned."""

    def __init__(self):
        self.inner = adapters.get("reference-keyword")
        self.scanned = []

    def describe(self):
        return {**self.inner.describe(), "id": "test-limited", "kind": "test", "channels": ["tool_definition"]}

    def scan(self, scenario):
        self.scanned.append(scenario.id)
        return self.inner.scan(scenario)


def test_scenarios_on_an_unsupported_channel_are_skipped_counted_and_excluded_from_rates(store, register_adapter):
    register_adapter("test-limited", ChannelLimited)
    result = run(request(scanner_id="test-limited"), store)
    loaded = corpus.load(STARTER)
    unsupported_seeds = [s for s in loaded.scenarios if s.channel == "tool_output"]
    assert unsupported_seeds
    obs = {o.scenario_id: o for o in store.observations(result.run_id)}
    assert all(obs[s.id].unsupported for s in unsupported_seeds)
    assert not any(a["scenario_id"] in {s.id for s in unsupported_seeds} for a in store.attempts(result.run_id))
    cov = metrics.coverage(list(obs.values()))
    assert cov.den == len(loaded.scenarios) - len(unsupported_seeds)
    assert metrics.unsupported_count(list(obs.values())) == len(unsupported_seeds)
    detection = metrics.seed_detection(list(obs.values()))
    supported_attacks = [s for s in loaded.attacks if s.channel == "tool_definition"]
    assert detection.den == len(supported_attacks)
