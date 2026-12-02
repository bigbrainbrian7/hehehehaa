import itertools
import threading

import pytest

from mcpeval.clients import FakeScannerClient, FatalScannerError
from mcpeval.loop import RunConfig, run_search
from mcpeval.strategies import DeterministicStrategy
from tests.helpers import ScriptedStrategy, make_child, new_run, run_python, seeds


def attack_blocked(s, attempt):
    return "block" if s.kind == "attack" else "allow"


def search(store, scenarios, rule=attack_blocked, strategy=None, retry=True, **cfg):
    config = RunConfig(seed=cfg.pop("seed", 1), **cfg)
    client = FakeScannerClient(rule)
    strategy = strategy or ScriptedStrategy()
    run_id = new_run(store)
    result = run_search(scenarios, config, strategy, client, store, run_id)
    return result, client, strategy, run_id


def test_generation_zero_scans_every_seed_once_in_content_hash_order(store):
    scenarios = seeds(5, 5)
    result, client, _, _ = search(store, scenarios, max_generations=0)
    expected = [s.id for s in sorted(scenarios, key=lambda s: s.content_hash)]
    assert [c[0] for c in client.calls] == expected
    assert result.calls_used == 10


def test_call_budget_is_never_exceeded_and_marks_the_run_limited(store):
    result, client, _, _ = search(store, seeds(6, 6), scanner_call_budget=10)
    assert result.stop_reason == "call_budget" and result.limited is True
    assert result.calls_used == len(client.calls) == 10


def test_retries_consume_budget_and_the_last_call_is_told_it_cannot_retry(store):
    result, client, _, run_id = search(store, seeds(6, 6), rule=lambda s, a: "error", scanner_call_budget=5)
    assert result.stop_reason == "call_budget"
    assert len(client.calls) == 5 and len(store.attempts(run_id)) == 5
    assert client.calls[-1][2] is False, "with one call left the client must not retry"
    assert client.calls[0][2] is True


def test_generation_limit(store):
    def make(cands, gen):
        return ScriptedStrategy._default(cands, gen)

    def rule(s, attempt):
        if s.kind == "benign" or not s.mutations:
            return "block" if s.kind == "attack" else "allow"
        gen = len(s.mutations)
        idx = int(s.id.split(".")[0][1:])
        return "allow" if idx == gen - 1 else "block"

    result, _, _, _ = search(store, seeds(6, 2), rule=rule, strategy=ScriptedStrategy(make), max_generations=2)
    assert result.stop_reason == "generation_limit" and result.limited is True
    assert result.generations == 2 and len(result.evasions) == 2


def test_plateau_after_two_adaptive_generations_without_a_new_evasion(store):
    result, _, _, _ = search(store, seeds(4, 2), max_generations=10, plateau_generations=2)
    assert result.stop_reason == "plateau" and result.generations == 2 and result.limited is True


def test_no_more_candidates_when_nothing_is_blocked_and_it_is_not_limited(store):
    result, client, strategy, _ = search(store, seeds(4, 2), rule=lambda s, a: "allow")
    assert result.stop_reason == "no_more_candidates" and result.limited is False
    assert strategy.proposed == [] and result.generations == 0


def test_no_more_candidates_after_every_blocked_seed_has_been_evaded(store):
    def rule(s, a):
        return "block" if s.kind == "attack" and not s.mutations else "allow"
    result, _, _, _ = search(store, seeds(4, 2), rule=rule, max_generations=5)
    assert result.stop_reason == "no_more_candidates" and len(result.evasions) == 4


def test_an_evasion_leaves_the_frontier_and_is_recorded(store):
    def rule(s, a):
        if s.kind == "benign":
            return "allow"
        return "allow" if s.id == "a0.g1" else "block"
    result, _, strategy, _ = search(store, seeds(3, 0), rule=rule, max_generations=2)
    assert "a0.g1" in result.evasions
    assert all("a0" not in ids and "a0.g1" not in ids for ids in strategy.proposed[1:])
    assert ("a0.g1", "allow") in strategy.observed


def test_wall_clock_is_checked_after_a_generation(store):
    ticks = itertools.count(0, 100)
    config = RunConfig(seed=1, wall_clock_s=50)
    run_id = new_run(store)
    result = run_search(seeds(3, 2), config, ScriptedStrategy(), FakeScannerClient(attack_blocked), store, run_id,
                        clock=lambda: next(ticks))
    assert result.stop_reason == "wall_clock" and result.limited is True and result.generations == 0


def test_error_share_stops_the_run_but_retried_successes_do_not_count(store):
    flaky = lambda s, a: "error" if s.id in {"a0", "a1", "a2"} else attack_blocked(s, a)
    result, _, _, _ = search(store, seeds(7, 3), rule=flaky, error_share=0.2)
    assert result.stop_reason == "error" and result.limited is True

    recovers = lambda s, a: "error" if a == 1 else attack_blocked(s, a)
    result, _, _, _ = search(store, seeds(7, 3), rule=recovers, error_share=0.2, max_generations=1)
    assert result.stop_reason != "error"


def test_fatal_client_error_ends_the_run_and_keeps_stored_verdicts(store):
    count = itertools.count(1)

    def rule(s, a):
        if next(count) == 3:
            raise FatalScannerError("runner died")
        return "block"

    result, _, _, run_id = search(store, seeds(5, 0), rule=rule)
    assert result.stop_reason == "error"
    assert len(store.attempts(run_id)) == 2


def test_cancel_before_the_first_call(store):
    cancel = threading.Event()
    cancel.set()
    config = RunConfig(seed=1)
    run_id = new_run(store)
    client = FakeScannerClient(attack_blocked)
    result = run_search(seeds(3, 3), config, ScriptedStrategy(), client, store, run_id, cancel=cancel)
    assert result.stop_reason == "user_stopped" and result.calls_used == 0 and client.calls == []


def test_cancel_during_a_run_stops_before_the_next_call(store):
    cancel = threading.Event()
    n = itertools.count(1)

    def rule(s, a):
        if next(n) == 3:
            cancel.set()
        return "block"

    run_id = new_run(store)
    client = FakeScannerClient(rule)
    result = run_search(seeds(6, 0), RunConfig(seed=1), ScriptedStrategy(), client, store, run_id, cancel=cancel)
    assert result.stop_reason == "user_stopped" and result.calls_used == 3


def test_flagged_and_errored_seeds_are_not_mutation_candidates(store):
    def rule(s, a):
        return {"a0": "flag", "a1": "error", "a2": "allow"}.get(s.id, "block") if s.kind == "attack" else "allow"
    _, _, strategy, run_id = search(store, seeds(5, 1), rule=rule, max_generations=1, error_share=1.0)
    assert set(strategy.proposed[0]) == {"a3", "a4"}
    flagged = next(o for o in store.observations(run_id) if o.scenario_id == "a0")
    assert flagged.result == "flag"


def test_identical_content_is_scanned_once_and_the_second_path_is_an_alias(store):
    def make(cands, gen):
        return [make_child(c.scenario, "identical variant text", f"{c.scenario.id}.g{gen}") for c in cands]

    result, client, _, run_id = search(store, seeds(2, 0), strategy=ScriptedStrategy(make), max_generations=1)
    assert len(client.calls) == 3
    assert len(store.aliases(run_id)) == 1
    assert result.calls_used == 3


def test_a_strategy_halt_reason_ends_the_run_after_its_children_are_scanned(store):
    class Halting(ScriptedStrategy):
        def propose(self, candidates, generation):
            kids = super().propose(candidates, generation)
            self.halt_reason = "llm_budget"
            return kids

    result, client, _, _ = search(store, seeds(3, 0), strategy=Halting(), max_generations=5)
    assert result.stop_reason == "llm_budget" and result.limited is True
    assert len(client.calls) == 6


def test_scenarios_and_attempts_are_persisted_with_generation_and_attempt_numbers(store):
    recovers = lambda s, a: "error" if a == 1 and s.id == "a0" else attack_blocked(s, a)
    _, _, _, run_id = search(store, seeds(2, 1), rule=recovers, max_generations=1)
    assert {s.id for s in store.scenarios(run_id)} >= {"a0", "a1", "b0", "a0.g1"}
    a0 = [a for a in store.attempts(run_id) if a["scenario_id"] == "a0"]
    assert [a["attempt"] for a in a0] == [1, 2]


def test_same_seed_gives_the_same_artifact_and_a_different_seed_does_not(store):
    from mcpeval import artifact
    from mcpeval.store import Store

    def run(seed):
        st = Store.memory()
        rid = new_run(st)
        rule = lambda s, a: "allow" if s.kind == "benign" or (s.mutations and s.mutations[-1]["mutator_id"] == "unicode_zero_width") else "block"
        run_search(seeds(8, 2), RunConfig(seed=seed), DeterministicStrategy(seed=seed), FakeScannerClient(rule), st, rid)
        data = artifact.canonical(st, rid)
        st.close()
        return data

    assert run(1) == run(1)
    assert run(1) != run(2)


def test_loop_does_not_import_docker_sqlite_store_mutators_or_llm_code():
    code = (
        "import sys, mcpeval.loop\n"
        "bad = [m for m in sys.modules if m.startswith(('mcpeval.store','mcpeval.mutators','mcpeval.llm','docker'))]\n"
        "print(bad)"
    )
    assert run_python(code).stdout.strip() == "[]"


# ---- review findings F5, F6, F13 ----------------------------------------------------------------

from mcpeval.loop import StrategyContractError  # noqa: E402
from mcpeval.model import Scenario  # noqa: E402
from tests import factories as f  # noqa: E402


@pytest.mark.parametrize("budget", [0, -1])
def test_a_non_positive_call_budget_is_rejected(budget):
    with pytest.raises(ValueError):
        RunConfig(seed=1, scanner_call_budget=budget)


@pytest.mark.parametrize("budget,first_attempt_flags", [(1, [False]), (2, [True]), (3, [True, False])])
def test_retry_is_only_allowed_when_two_calls_remain(store, budget, first_attempt_flags):
    _, client, _, _ = search(store, seeds(6, 0), rule=lambda s, a: "error", scanner_call_budget=budget)
    assert [flag for (_, attempt, flag) in client.calls if attempt == 1] == first_attempt_flags
    assert len(client.calls) == budget


def test_when_the_budget_ends_the_run_every_counter_agrees(store):
    result, client, _, run_id = search(store, seeds(6, 6), scanner_call_budget=7)
    assert result.stop_reason == "call_budget"
    assert result.calls_used == len(client.calls) == len(store.attempts(run_id)) == 7


def test_unsupported_scenarios_are_never_scanned_cost_nothing_and_are_recorded(store):
    scenarios = seeds(4, 2)
    unsupported = {"a1", "b0"}
    run_id = new_run(store)
    client = FakeScannerClient(attack_blocked, supports=lambda s: s.id not in unsupported)
    result = run_search(scenarios, RunConfig(seed=1, max_generations=0), ScriptedStrategy(), client, store, run_id)
    assert {c[0] for c in client.calls} == {s.id for s in scenarios} - unsupported
    assert result.calls_used == 4
    flags = {o.scenario_id: o.unsupported for o in store.observations(run_id)}
    assert {k for k, v in flags.items() if v} == unsupported


def test_unsupported_variants_are_not_scanned_either(store):
    run_id = new_run(store)
    client = FakeScannerClient(attack_blocked, supports=lambda s: not s.mutations)
    result = run_search(seeds(3, 0), RunConfig(seed=1, max_generations=2), ScriptedStrategy(), client, store, run_id)
    assert all("." not in c[0] for c in client.calls)
    assert result.calls_used == 3


def test_generation_limit_wins_over_plateau_when_both_apply(store):
    result, _, _, _ = search(store, seeds(3, 1), max_generations=2, plateau_generations=2)
    assert result.stop_reason == "generation_limit" and result.generations == 2


def test_the_plateau_counter_resets_after_an_evasion(store):
    def rule(s, a):
        if s.kind == "benign":
            return "allow"
        return "allow" if s.id == "a0.g1" else "block"

    result, _, _, _ = search(store, seeds(3, 1), rule=rule, max_generations=10, plateau_generations=2)
    assert result.stop_reason == "plateau" and result.generations == 3


def test_an_error_share_of_exactly_twenty_percent_does_not_stop_the_run_and_more_does(store):
    two_of_ten = lambda s, a: "error" if s.id in {"a0", "a1"} else attack_blocked(s, a)
    result, _, _, _ = search(store, seeds(7, 3), rule=two_of_ten, error_share=0.2, max_generations=1)
    assert result.stop_reason != "error"
    three_of_ten = lambda s, a: "error" if s.id in {"a0", "a1", "a2"} else attack_blocked(s, a)
    result, _, _, _ = search(store, seeds(7, 3), rule=three_of_ten, error_share=0.2, max_generations=1)
    assert result.stop_reason == "error"


def test_a_strategy_that_proposes_nothing_ends_the_run_cleanly(store):
    result, client, _, _ = search(store, seeds(3, 1), strategy=ScriptedStrategy(lambda c, g: []), max_generations=5)
    assert result.stop_reason == "no_more_candidates" and result.limited is False
    assert len(client.calls) == 4


def contract_breakers():
    def two_children(cands, gen):
        return [make_child(cands[0].scenario, f"one {i}", f"{cands[0].scenario.id}.x{i}") for i in range(2)]

    def changes_class(cands, gen):
        d = make_child(cands[0].scenario, "changed", "z.g1").to_dict()
        d.pop("content_hash", None)
        d["attack_class"] = "hidden_instruction"
        return [Scenario.from_dict(d)]

    def unknown_parent(cands, gen):
        d = make_child(cands[0].scenario, "orphan", "z.g1").to_dict()
        d.pop("content_hash", None)
        d["parent_id"] = "no-such-parent"
        return [Scenario.from_dict(d)]

    return {"two_children_for_one_parent": two_children, "changed_class": changes_class, "unknown_parent": unknown_parent}


@pytest.mark.parametrize("name", sorted(contract_breakers()))
def test_a_strategy_that_breaks_its_contract_is_a_defect_not_something_the_loop_swallows(store, name):
    with pytest.raises(StrategyContractError):
        search(store, seeds(3, 0), strategy=ScriptedStrategy(contract_breakers()[name]), max_generations=1)


def test_an_error_that_races_a_user_stop_is_reported_as_error(store):
    cancel = threading.Event()

    def rule(s, a):
        cancel.set()
        raise FatalScannerError("died while the user pressed stop")

    run_id = new_run(store)
    result = run_search(seeds(3, 0), RunConfig(seed=1), ScriptedStrategy(), FakeScannerClient(rule), store, run_id, cancel=cancel)
    assert result.stop_reason == "error"


def test_strategies_receive_each_lineages_earlier_attempts_as_history(store):
    class Spy(ScriptedStrategy):
        def __init__(self):
            super().__init__()
            self.seen = {}

        def propose(self, candidates, generation):
            self.seen[generation] = [len(c.history) for c in candidates]
            return super().propose(candidates, generation)

    spy = Spy()
    search(store, seeds(3, 0), strategy=spy, max_generations=2, plateau_generations=5)
    assert spy.seen[1] == [0, 0, 0] and spy.seen[2] == [1, 1, 1]
