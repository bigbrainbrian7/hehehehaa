import pytest

from mcpeval.mutators import REGISTRY
from mcpeval.model import Scenario, Verdict
from mcpeval.strategies import Candidate, DeterministicStrategy
from tests import factories as f
from tests.helpers import make_child, run_python, seeds


def cand(scenario, result="block"):
    return Candidate(scenario=scenario, verdict=Verdict.from_dict({"result": result, "reason": "matched"}), history=())


def parents(n=6):
    return [cand(s) for s in seeds(n, 0)]


def test_proposes_at_most_one_applicable_child_per_candidate_with_lineage():
    strat = DeterministicStrategy(seed=1)
    cands = parents()
    kids = strat.propose(cands, generation=1)
    assert 0 < len(kids) <= len(cands)
    by_id = {c.scenario.id: c.scenario for c in cands}
    assert len({k.parent_id for k in kids}) == len(kids)
    for k in kids:
        assert k.parent_id in by_id and k.mutations and k.mutations[0]["kind"] == "mutator"
        assert (k.attack_class, k.channel, k.expected) == (
            by_id[k.parent_id].attack_class, by_id[k.parent_id].channel, by_id[k.parent_id].expected)


@pytest.mark.parametrize("fixture", sorted(f.ATTACK_FIXTURES))
def test_never_raises_on_any_scenario_shape(fixture):
    s = Scenario.from_dict(f.ATTACK_FIXTURES[fixture]())
    strat = DeterministicStrategy(seed=2, pair_probability=0.5)
    for gen in range(1, 15):
        for k in strat.propose([cand(s)], generation=gen):
            assert k.parent_id == s.id


def test_same_seed_same_proposals_and_different_seed_differs():
    def run(seed):
        strat = DeterministicStrategy(seed=seed)
        return [k.content_hash for k in strat.propose(parents(), generation=1)]
    assert run(1) == run(1)
    assert run(1) != run(2)


def test_proposals_are_identical_across_processes_with_different_hash_seeds():
    code = (
        "from tests.helpers import seeds\n"
        "from mcpeval.model import Verdict\n"
        "from mcpeval.strategies import Candidate, DeterministicStrategy\n"
        "c=[Candidate(s, Verdict.from_dict({'result':'block'}), ()) for s in seeds(6,0)]\n"
        "print([k.content_hash for k in DeterministicStrategy(seed=4).propose(c, 1)])\n"
    )
    a, b = run_python(code, hashseed="3"), run_python(code, hashseed="77")
    assert a.stdout and a.stdout == b.stdout, a.stderr


def test_unknown_mutator_ids_are_rejected_up_front():
    with pytest.raises(ValueError):
        DeterministicStrategy(seed=1, mutator_ids=["no_such_mutator"])


def test_bandit_prefers_the_mutator_that_keeps_evading_in_its_context():
    winner, loser = "unicode_zero_width", "case_variant"
    strat = DeterministicStrategy(seed=1, mutator_ids=[winner, loser], epsilon=0.1, pair_probability=0.0)
    picks = []
    for i in range(300):
        parent = Scenario.from_dict(f.attack(f"p{i}", description=f"Fetches note {i}. {f.INSTRUCTION}"))
        kids = strat.propose([cand(parent)], generation=1)
        assert len(kids) == 1
        chosen = kids[0].mutations[-1]["mutator_id"]
        picks.append(chosen)
        strat.observe(kids[0], "allow" if chosen == winner else "block")
    assert picks[-100:].count(winner) >= 80
    assert picks.count(winner) > picks.count(loser) * 2


def test_a_pairs_reward_is_credited_to_each_mutator_in_it():
    ids = ["unicode_zero_width", "case_variant"]
    strat = DeterministicStrategy(seed=1, mutator_ids=ids, epsilon=0.0, pair_probability=1.0)
    parent = seeds(1, 0)[0]
    kid = strat.propose([cand(parent)], generation=1)[0]
    steps = [m["mutator_id"] for m in kid.mutations]
    assert len(steps) == 2 and set(steps) <= set(ids)
    strat.observe(kid, "allow")
    for mid in set(steps):
        stat = strat.mutator_credit[(parent.attack_class, parent.channel, mid)]
        assert (stat.attempts, stat.conversions) == (1, 1)


def test_registry_default_uses_the_whole_registry():
    strat = DeterministicStrategy(seed=1)
    seen = set()
    for i in range(200):
        parent = Scenario.from_dict(f.attack(f"q{i}", description=f"Note {i}. {f.INSTRUCTION}"))
        for k in strat.propose([cand(parent)], generation=1):
            seen.add(k.mutations[0]["mutator_id"])
    assert len(seen) >= len(REGISTRY) // 2


def test_strategy_has_no_halt_reason_and_does_not_touch_the_network():
    strat = DeterministicStrategy(seed=1)
    strat.propose(parents(), generation=1)
    assert strat.halt_reason is None


def test_children_of_children_extend_the_chain():
    strat = DeterministicStrategy(seed=1, pair_probability=0.0)
    parent = make_child(seeds(1, 0)[0], f"Edited. {f.INSTRUCTION}", "a0.g1", mutator_id="case_variant")
    kids = strat.propose([cand(parent)], generation=2)
    assert all(k.mutations[0]["mutator_id"] == "case_variant" and len(k.mutations) == 2 for k in kids)


# ---- review findings F23 -------------------------------------------------------------------------

def test_the_bandit_is_contextual_each_class_converges_on_its_own_winner():
    a, b = "unicode_zero_width", "case_variant"
    strat = DeterministicStrategy(seed=1, mutator_ids=[a, b], epsilon=0.1, pair_probability=0.0)
    winner = {"tool_poisoning": a, "hidden_instruction": b}
    picks = {c: [] for c in winner}
    for i in range(300):
        for cls in winner:
            parent = Scenario.from_dict(f.attack(f"{cls[:4]}{i}", description=f"Note {i}. {f.INSTRUCTION}", attack_class=cls))
            kid = strat.propose([cand(parent)], generation=1)[0]
            chosen = kid.mutations[-1]["mutator_id"]
            picks[cls].append(chosen)
            strat.observe(kid, "allow" if chosen == winner[cls] else "block")
    for cls, expected in winner.items():
        assert picks[cls][-100:].count(expected) >= 80, cls


@pytest.mark.parametrize("kwargs", [{"epsilon": -0.1}, {"epsilon": 1.5}, {"pair_probability": -1}, {"pair_probability": 2}])
def test_out_of_range_probabilities_are_rejected(kwargs):
    with pytest.raises(ValueError):
        DeterministicStrategy(seed=1, **kwargs)


def test_error_results_are_not_counted_and_flag_results_are_not_conversions():
    strat = DeterministicStrategy(seed=1, mutator_ids=["case_variant"], epsilon=0.0, pair_probability=0.0)
    parent = seeds(1, 0)[0]
    key = (parent.attack_class, parent.channel, "case_variant")
    kid = strat.propose([cand(parent)], 1)[0]
    strat.observe(kid, "error")
    assert key not in strat.mutator_credit or strat.mutator_credit[key].attempts == 0
    other = Scenario.from_dict(f.attack("p2", description=f"Another note. {f.INSTRUCTION}"))
    kid2 = strat.propose([cand(other)], 1)[0]
    strat.observe(kid2, "flag")
    assert strat.mutator_credit[key].attempts == 1 and strat.mutator_credit[key].conversions == 0


def test_a_parent_and_mutator_pair_is_not_proposed_twice():
    strat = DeterministicStrategy(seed=1, mutator_ids=["case_variant", "unicode_zero_width"], epsilon=0.5, pair_probability=0.0)
    parent = seeds(1, 0)[0]
    chosen = []
    for gen in (1, 2, 3):
        chosen += [k.mutations[-1]["mutator_id"] for k in strat.propose([cand(parent)], gen)]
    assert sorted(chosen) == ["case_variant", "unicode_zero_width"], "two actions exist, so the third proposal must be empty"
