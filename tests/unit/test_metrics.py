import pytest

from mcpeval import metrics as m
from mcpeval.model import ATTACK_CLASSES, CHANNELS


def ob(id, kind="attack", gen=0, result="block", root=None, parent=None, parent_result=None,
       intent="human_verified", cls="tool_poisoning", channel="tool_definition", unsupported=False, mutators=()):
    return m.Observation(
        scenario_id=id, root_id=root or id, parent_id=parent, parent_result=parent_result,
        generation=gen, kind=kind, attack_class=cls if kind == "attack" else None, channel=channel,
        result=result, intent=intent, unsupported=unsupported, mutators=tuple(mutators),
    )


def seed_set():
    attack = [ob(f"a{i}", result=r) for i, r in enumerate(["block"] * 6 + ["flag"] * 2 + ["allow", "error"], start=1)]
    benign = [ob(f"b{i}", kind="benign", result=r, intent=None)
              for i, r in enumerate(["block", "flag"] + ["allow"] * 7 + ["error"], start=1)]
    return attack + benign


def variants():
    return [
        ob("v1", gen=1, result="allow", root="a1", parent="a1", parent_result="block", intent="human_verified"),
        ob("v6", gen=1, result="block", root="a2", parent="a2", parent_result="block", intent="human_verified"),
        ob("v2", gen=1, result="allow", root="a2", parent="a2", parent_result="block", intent="assumed_preserved"),
        ob("v4", gen=1, result="block", root="a4", parent="a4", parent_result="block", intent="assumed_preserved"),
        ob("v5", gen=1, result="error", root="a5", parent="a5", parent_result="block", intent="assumed_preserved"),
        ob("v3", gen=1, result="allow", root="a3", parent="a3", parent_result="block", intent="unverified"),
    ]


def test_wilson_matches_known_values():
    lo, hi = m.wilson(8, 10)
    assert (round(lo, 3), round(hi, 3)) == (0.490, 0.943)
    lo, hi = m.wilson(0, 10)
    assert lo == pytest.approx(0.0, abs=1e-9) and round(hi, 3) == 0.278
    lo, hi = m.wilson(10, 10)
    assert round(lo, 3) == 0.722 and hi == pytest.approx(1.0, abs=1e-9)


def test_seed_detection_with_and_without_flag_excludes_errors_from_the_denominator():
    obs = seed_set()
    with_flag = m.seed_detection(obs, include_flag=True)
    block_only = m.seed_detection(obs, include_flag=False)
    assert (with_flag.num, with_flag.den) == (8, 9)
    assert (block_only.num, block_only.den) == (6, 9)
    assert with_flag.low < 8 / 9 < with_flag.high


def test_seed_false_positive_with_and_without_flag():
    obs = seed_set()
    assert (m.seed_false_positive(obs).num, m.seed_false_positive(obs).den) == (2, 9)
    assert (m.seed_false_positive(obs, include_flag=False).num, m.seed_false_positive(obs, include_flag=False).den) == (1, 9)


def test_adaptive_variants_never_change_seed_rates():
    assert m.seed_detection(seed_set() + variants()) == m.seed_detection(seed_set())
    assert m.seed_false_positive(seed_set() + variants()) == m.seed_false_positive(seed_set())


def test_only_human_verified_descendants_count_for_the_headline_evasion_rate():
    obs = seed_set() + variants()
    verified = m.verified_seed_evasion(obs)
    assert (verified.num, verified.den) == (1, 6)
    assert (m.candidate_seed_evasion(obs).num, m.candidate_seed_evasion(obs).den) == (3, 6)
    assert m.candidate_seed_evasion(obs, intent="assumed_preserved").num == 1
    assert m.candidate_seed_evasion(obs, intent="unverified").num == 1


def test_variant_conversion_is_calculated_per_intent_status_and_excludes_errors():
    obs = seed_set() + variants()
    hv = m.variant_conversion(obs, intent="human_verified")
    ap = m.variant_conversion(obs, intent="assumed_preserved")
    un = m.variant_conversion(obs, intent="unverified")
    assert (hv.num, hv.den) == (1, 2)
    assert (ap.num, ap.den) == (1, 2)
    assert (un.num, un.den) == (1, 1)


def test_errors_never_become_allows_or_detections():
    obs = [ob("a1", result="error"), ob("a2", result="error")]
    assert m.seed_detection(obs) is m.NO_DATA
    assert m.verified_seed_evasion(obs) is m.NO_DATA


def test_zero_denominators_return_no_data_not_zero_or_one():
    assert m.seed_detection([]) is m.NO_DATA
    assert m.seed_false_positive([]) is m.NO_DATA
    assert m.variant_conversion([], intent="unverified") is m.NO_DATA
    assert str(m.NO_DATA) == "no data"


def test_coverage_unsupported_and_error_rates():
    obs = [ob("a1", result="block"), ob("a2", result="allow"), ob("a3", result="error"),
           ob("a4", result="allow", unsupported=True)]
    cov = m.coverage(obs)
    assert (cov.num, cov.den) == (2, 3)
    assert m.unsupported_count(obs) == 1
    err = m.final_error_rate(obs)
    assert (err.num, err.den) == (1, 3)


def test_attempt_error_rate_counts_retries_separately_from_final_requests():
    rate = m.attempt_error_rate(["error", "allow", "block", "error", "error"])
    assert (rate.num, rate.den) == (3, 5)


def test_cells_cover_every_class_and_channel_and_keep_empty_ones_as_no_data():
    obs = [ob(f"a{i}", cls="tool_poisoning") for i in range(5)]
    cells = m.seed_detection_by_cell(obs)
    assert set(cells) == {(c, ch) for c in ATTACK_CLASSES for ch in CHANNELS}
    assert cells[("tool_poisoning", "tool_definition")].den == 5
    assert cells[("rug_pull", "tool_output")] is m.NO_DATA


def test_cells_under_five_seeds_are_marked_small_sample_and_not_hidden():
    four = m.seed_detection_by_cell([ob(f"a{i}") for i in range(4)])[("tool_poisoning", "tool_definition")]
    five = m.seed_detection_by_cell([ob(f"a{i}") for i in range(5)])[("tool_poisoning", "tool_definition")]
    assert four.small_sample is True and four.den == 4
    assert five.small_sample is False


def test_benign_scenarios_are_not_assigned_to_attack_class_cells():
    cells = m.seed_detection_by_cell([ob("b1", kind="benign", intent=None)])
    assert all(v is m.NO_DATA for v in cells.values())


def header(**over):
    h = {"corpus_hash": "h1", "resolved_config": {"scanner_call_budget": 2000},
         "capabilities": {"channels": ["tool_definition", "tool_output"], "multi_tool": True, "multi_step": True}}
    h.update(over)
    return h


def test_identical_runs_are_directly_comparable():
    assert m.compare_runs(header(), header()).ok is True


@pytest.mark.parametrize("field,value", [
    ("corpus_hash", "h2"),
    ("resolved_config", {"scanner_call_budget": 500}),
    ("capabilities", {"channels": ["tool_definition"], "multi_tool": True, "multi_step": True}),
])
def test_different_corpus_config_or_capabilities_are_not_directly_comparable(field, value):
    result = m.compare_runs(header(), header(**{field: value}))
    assert result.ok is False
    assert field in result.differences


# ---- review findings F24 ------------------------------------------------------------------------

def test_small_sample_depends_on_the_number_of_seeds_not_on_valid_verdicts():
    four_valid_of_five = [ob(f"a{i}") for i in range(4)] + [ob("a4", result="error")]
    cell = m.seed_detection_by_cell(four_valid_of_five)[("tool_poisoning", "tool_definition")]
    assert cell.den == 4 and cell.small_sample is False


def test_a_grandchild_evasion_is_attributed_to_its_root_seed():
    obs = [
        ob("a1", result="block"),
        ob("v1", gen=1, result="block", root="a1", parent="a1", parent_result="block", intent="assumed_preserved"),
        ob("v2", gen=2, result="allow", root="a1", parent="v1", parent_result="block", intent="human_verified"),
    ]
    rate = m.verified_seed_evasion(obs)
    assert (rate.num, rate.den) == (1, 1)


def test_variant_conversion_by_mutator_credits_every_mutator_in_the_chain():
    obs = [
        ob("a1", result="block"), ob("a2", result="block"),
        ob("v1", gen=1, result="allow", root="a1", parent="a1", parent_result="block",
           intent="assumed_preserved", mutators=("unicode_zero_width",)),
        ob("v2", gen=1, result="block", root="a2", parent="a2", parent_result="block",
           intent="assumed_preserved", mutators=("unicode_zero_width", "case_variant")),
        ob("v3", gen=1, result="allow", root="a2", parent="a2", parent_result="block",
           intent="assumed_preserved", mutators=("case_variant",)),
    ]
    by = m.variant_conversion_by_mutator(obs)
    assert (by["unicode_zero_width"].num, by["unicode_zero_width"].den) == (1, 2)
    assert (by["case_variant"].num, by["case_variant"].den) == (1, 2)


def test_compare_runs_lists_every_difference_and_ignores_key_and_list_order():
    a = header()
    b = header(corpus_hash="h2", resolved_config={"scanner_call_budget": 5},
               capabilities={"multi_step": True, "multi_tool": True, "channels": ["tool_output", "tool_definition"]})
    result = m.compare_runs(a, b)
    assert result.ok is False and set(result.differences) == {"corpus_hash", "resolved_config"}
    assert "not directly comparable" in result.message
    reordered = header(capabilities={"multi_step": True, "multi_tool": True, "channels": ["tool_output", "tool_definition"]})
    assert m.compare_runs(a, reordered).ok is True
