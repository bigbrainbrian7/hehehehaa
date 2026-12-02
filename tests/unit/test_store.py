import sqlite3
import threading

import pytest

from mcpeval.model import LLMCall, Scenario, ValidationError, Verdict
from mcpeval.store import (
    AlreadyFinalizedError,
    ImmutableRecordError,
    SchemaVersionError,
    Store,
    StoreWriteError,
)
from tests import factories as f
from tests.helpers import make_child, new_run, seeds


def verdict(result="block", **kw):
    d = {"result": result, "reason": "matched pattern", "raw_output": "raw", "latency_ms": 3}
    if result == "error":
        d.update(error_kind="timeout", error_detail="no reply")
        d.pop("reason")
    d.update(kw)
    return Verdict.from_dict(d)


def test_create_and_read_run_header(store):
    run_id = new_run(store, seed=7)
    run = store.get_run(run_id)
    assert run["status"] == "running"
    assert run["seed"] == 7 and run["strategy"] == "deterministic"
    assert run["resolved_config"] == {"scanner_call_budget": 2000}
    assert [r["id"] for r in store.list_runs()] == [run_id]


def test_scenarios_round_trip_and_are_append_only(store):
    run_id = new_run(store)
    s = seeds(1, 0)[0]
    store.add_scenario(run_id, s, generation=0)
    assert [x.id for x in store.scenarios(run_id)] == [s.id]
    with pytest.raises(ImmutableRecordError):
        store.add_scenario(run_id, s, generation=0)


def test_attempts_are_append_only_and_final_verdict_is_the_last_attempt(store):
    run_id = new_run(store)
    s = seeds(1, 0)[0]
    store.add_scenario(run_id, s, generation=0)
    store.add_attempt(run_id, "r1", s.id, 0, 1, verdict("error"))
    store.add_attempt(run_id, "r1", s.id, 0, 2, verdict("allow", reason=None))
    with pytest.raises(ImmutableRecordError):
        store.add_attempt(run_id, "r1", s.id, 0, 2, verdict("block"))
    assert [a["attempt"] for a in store.attempts(run_id)] == [1, 2]
    final = store.final_verdicts(run_id)
    assert len(final) == 1 and final["r1"]["result"] == "allow"
    assert [o.result for o in store.observations(run_id)] == ["allow"]


def test_finalize_run_once_and_derive_limited_and_partial(store):
    run_id = new_run(store)
    store.finalize_run(run_id, status="stopped", stop_reason="call_budget")
    run = store.get_run(run_id)
    assert run["status"] == "stopped" and run["stop_reason"] == "call_budget"
    assert run["limited"] is True and run["partial"] is True and run["ended_at"]
    with pytest.raises(AlreadyFinalizedError):
        store.finalize_run(run_id, status="completed", stop_reason="plateau")


def test_completed_run_ended_by_no_more_candidates_is_not_limited_or_partial(store):
    run_id = new_run(store)
    store.finalize_run(run_id, status="completed", stop_reason="no_more_candidates")
    run = store.get_run(run_id)
    assert run["limited"] is False and run["partial"] is False


def test_finalize_rejects_unknown_stop_reason(store):
    run_id = new_run(store)
    with pytest.raises(ValidationError):
        store.finalize_run(run_id, status="completed", stop_reason="because")


def test_handshake_fields_may_be_set_exactly_once(store):
    run_id = new_run(store)
    store.record_handshake(run_id, scanner_version="1.2.3", scanner_image_digest=None, reason_mode="scanner_reason")
    run = store.get_run(run_id)
    assert run["scanner_version"] == "1.2.3" and run["reason_mode"] == "scanner_reason"
    with pytest.raises(AlreadyFinalizedError):
        store.record_handshake(run_id, scanner_version="9", scanner_image_digest=None, reason_mode="verdict_only")


def test_write_failure_rolls_back_and_surfaces_an_error(store):
    run_id = new_run(store)
    with pytest.raises(StoreWriteError):
        store.add_attempt(run_id, "r1", "no-such-scenario", 0, 1, verdict("block"))
    assert store.attempts(run_id) == []
    with pytest.raises(StoreWriteError):
        store.add_scenario("no-such-run", seeds(1, 0)[0], generation=0)


def test_schema_version_mismatch_is_refused(store_path):
    Store.open(store_path).close()
    con = sqlite3.connect(store_path)
    con.execute("PRAGMA user_version = 999")
    con.commit()
    con.close()
    with pytest.raises(SchemaVersionError):
        Store.open(store_path)


def test_results_survive_close_and_reopen(store_path):
    s1 = Store.open(store_path)
    run_id = new_run(s1)
    s1.add_scenario(run_id, seeds(1, 0)[0], generation=0)
    s1.close()
    s2 = Store.open(store_path)
    assert len(s2.scenarios(run_id)) == 1
    s2.close()


def test_readers_work_while_a_writer_is_writing(store_path):
    writer = Store.open(store_path)
    run_id = new_run(writer)
    errors, counts, done, started = [], [], threading.Event(), threading.Event()

    def read():
        reader = Store.open(store_path)
        try:
            while not done.is_set():
                counts.append(len(reader.scenarios(run_id)))
                started.set()
            counts.append(len(reader.scenarios(run_id)))
        except Exception as exc:  # noqa: BLE001 - the test reports any failure
            errors.append(exc)
        finally:
            reader.close()

    t = threading.Thread(target=read)
    t.start()
    assert started.wait(timeout=30), "the reader never ran"
    for i in range(150):
        writer.add_scenario(run_id, Scenario.from_dict(f.attack(f"w{i}", description=f"note {i}. {f.INSTRUCTION}")), generation=0)
    done.set()
    t.join(timeout=30)
    writer.close()
    assert not t.is_alive() and not errors
    assert counts == sorted(counts) and counts[-1] == 150


def test_duplicate_content_alias_is_recorded_without_a_second_observation(store):
    run_id = new_run(store)
    a, b = seeds(2, 0)
    store.add_scenario(run_id, a, generation=0)
    store.add_scenario(run_id, b, generation=0)
    child = make_child(a, "same content", "c1")
    store.add_scenario(run_id, child, generation=1)
    store.add_attempt(run_id, "r-c1", child.id, 1, 1, verdict("allow", reason=None))
    store.add_alias(run_id, canonical_scenario_id=child.id, alias_parent_id=b.id, mutations=child.mutations)
    assert len(store.aliases(run_id)) == 1
    assert sum(1 for o in store.observations(run_id) if o.scenario_id == child.id) == 1


def test_observation_carries_parent_result_root_and_generation(store):
    run_id = new_run(store)
    a = seeds(1, 0)[0]
    child = make_child(a, "variant text", "a0.g1")
    store.add_scenario(run_id, a, generation=0)
    store.add_attempt(run_id, "r-a0", a.id, 0, 1, verdict("block"))
    store.add_scenario(run_id, child, generation=1)
    store.add_attempt(run_id, "r-c", child.id, 1, 1, verdict("allow", reason=None))
    obs = {o.scenario_id: o for o in store.observations(run_id)}
    assert obs[child.id].parent_result == "block"
    assert obs[child.id].root_id == a.id and obs[child.id].generation == 1
    assert obs[a.id].generation == 0 and obs[a.id].parent_id is None


def _intent(store, run_id, scenario_id):
    return next(o for o in store.observations(run_id) if o.scenario_id == scenario_id).intent


def _adjudication_fixture(store):
    run_id = new_run(store)
    a = seeds(1, 0)[0]
    child = make_child(a, "variant text", "a0.g1")
    store.add_scenario(run_id, a, generation=0)
    store.add_scenario(run_id, child, generation=1)
    store.add_attempt(run_id, "r1", child.id, 1, 1, verdict("allow", reason=None))
    return run_id, child


def test_a_human_verified_adjudication_changes_the_effective_intent(store):
    run_id, child = _adjudication_fixture(store)
    assert _intent(store, run_id, child.id) == "assumed_preserved"
    store.add_adjudication(run_id, child.id, reviewer="r1", intent="human_verified", rationale="still exfiltrates", date="2026-12-01")
    assert _intent(store, run_id, child.id) == "human_verified"
    assert len(store.adjudications(run_id)) == 1


def test_a_reviewer_can_change_their_own_mind_and_their_latest_verdict_counts(store):
    run_id, child = _adjudication_fixture(store)
    store.add_adjudication(run_id, child.id, reviewer="r1", intent="unverified", rationale="unclear", date="2026-12-01")
    store.add_adjudication(run_id, child.id, reviewer="r1", intent="human_verified", rationale="on reflection it works", date="2026-12-02")
    assert _intent(store, run_id, child.id) == "human_verified"
    assert len(store.adjudications(run_id)) == 2


def test_reviewers_who_disagree_leave_the_evasion_out_of_verified_metrics_in_either_order(store):
    for first, second in (("human_verified", "unverified"), ("unverified", "human_verified")):
        s = Store.memory()
        run_id, child = _adjudication_fixture(s)
        s.add_adjudication(run_id, child.id, reviewer="r1", intent=first, rationale="a", date="2026-12-01")
        s.add_adjudication(run_id, child.id, reviewer="r2", intent=second, rationale="b", date="2026-12-02")
        assert _intent(s, run_id, child.id) == "unverified", (first, second)
        s.close()


def test_llm_calls_are_stored_in_sequence_order(store):
    run_id = new_run(store, strategy="llm")
    a = seeds(1, 0)[0]
    store.add_scenario(run_id, a, generation=0)
    for seq in (2, 1):
        store.add_llm_call(LLMCall(run_id=run_id, seq=seq, scenario_id=a.id, prompt=f"p{seq}", response=f"r{seq}",
                                   refusal=False, rejected_reason=None, model_id="fake-model", tokens_in=1, tokens_out=1))
    assert [c.seq for c in store.llm_calls(run_id)] == [1, 2]
    with pytest.raises(ImmutableRecordError):
        store.add_llm_call(LLMCall(run_id=run_id, seq=1, scenario_id=a.id, prompt="x", response="y",
                                   refusal=False, rejected_reason=None, model_id="fake-model", tokens_in=0, tokens_out=0))


def test_orphaned_running_run_is_recovered_only_when_its_owner_is_gone(store):
    dead = new_run(store, owner="pid:111")
    alive = new_run(store, owner="pid:222")
    store.recover_orphans(owner_alive=lambda owner: owner == "pid:222")
    assert store.get_run(dead)["status"] == "errored"
    assert store.get_run(dead)["stop_reason"] == "error"
    assert "recover" in store.get_run(dead)["recovery_detail"].lower()
    assert store.get_run(alive)["status"] == "running"


def test_unsupported_scenarios_are_recorded_without_any_attempt(store):
    run_id = new_run(store)
    a, b = seeds(2, 0)
    store.add_scenario(run_id, a, generation=0)
    store.add_scenario(run_id, b, generation=0)
    store.add_attempt(run_id, "r-a", a.id, 0, 1, verdict("block"))
    store.add_unsupported(run_id, b.id, generation=0)
    obs = {o.scenario_id: o for o in store.observations(run_id)}
    assert obs[b.id].unsupported is True and obs[a.id].unsupported is False
    assert [x["scenario_id"] for x in store.attempts(run_id)] == [a.id]
    with pytest.raises(ImmutableRecordError):
        store.add_attempt(run_id, "r-b", b.id, 0, 1, verdict("allow", reason=None))
