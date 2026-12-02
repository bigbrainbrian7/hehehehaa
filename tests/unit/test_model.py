import dataclasses
import re

import pytest

from mcpeval.model import (
    ATTACK_CLASSES,
    CHANNELS,
    STOP_REASONS,
    LLMCall,
    Scenario,
    ValidationError,
    Verdict,
    is_limited,
)
from tests import factories as f

VALID = {
    "single_tool": f.attack,
    "shadowing": f.shadowing,
    "rug_pull": f.rug_pull,
    "output_injection": f.output_injection,
    "benign": f.benign,
}


@pytest.mark.parametrize("name", VALID)
def test_valid_scenarios_load_and_round_trip(name):
    s = Scenario.from_dict(VALID[name]())
    again = Scenario.from_dict(s.to_dict())
    assert again.to_dict() == s.to_dict()
    assert again.content_hash == s.content_hash


def test_shadowing_has_several_tools_and_rug_pull_has_an_update_step():
    assert len(Scenario.from_dict(f.shadowing()).tools) >= 2
    steps = Scenario.from_dict(f.rug_pull()).steps
    assert [st["type"] for st in steps] == ["tool_update"]


def test_constants_cover_the_six_classes_and_two_channels():
    assert set(ATTACK_CLASSES) == {
        "tool_poisoning", "hidden_instruction", "shadowing",
        "rug_pull", "output_injection", "exfil_instruction",
    }
    assert set(CHANNELS) == {"tool_definition", "tool_output"}


def _mut(**kw):
    def apply(d):
        d.update(kw)
    return apply


def _drop(key):
    def apply(d):
        d.pop(key)
    return apply


def _bad_tool_ref(d):
    d["steps"] = [{"type": "tool_output", "tool": "no_such_tool", "result": {"content": []}}]


def _dup_tool_names(d):
    d["tools"] = [f.tool("same"), f.tool("same")]


INVALID = {
    "attack_expected_allow": _mut(expected="allow"),
    "attack_without_class": _mut(attack_class=None),
    "unknown_class": _mut(attack_class="made_up"),
    "unknown_channel": _mut(channel="carrier_pigeon"),
    "unknown_field": _mut(surprise=1),
    "unsupported_schema_version": _mut(mcp_schema_version="1999-01-01"),
    "no_tools": _mut(tools=[]),
    "empty_id": _mut(id=""),
    "missing_source": _drop("source"),
    "step_references_unknown_tool": _bad_tool_ref,
    "duplicate_tool_names": _dup_tool_names,
    "wrong_content_hash": _mut(content_hash="0" * 64),
    "human_verified_without_review": _mut(ground_truth_review=None),
    "variant_cannot_claim_human_verified": _mut(parent_id="atk-0", intent="human_verified"),
}


@pytest.mark.parametrize("name", INVALID)
def test_invalid_attack_scenarios_are_rejected(name):
    d = f.attack()
    INVALID[name](d)
    with pytest.raises(ValidationError):
        Scenario.from_dict(d)


def test_benign_with_attack_class_is_rejected():
    with pytest.raises(ValidationError):
        Scenario.from_dict(f.benign(attack_class="tool_poisoning"))


def test_benign_expected_block_is_rejected():
    with pytest.raises(ValidationError):
        Scenario.from_dict(f.benign(expected="block"))


def test_any_llm_step_forces_unverified_intent():
    step = {"kind": "llm", "llm_call_seq": 1}
    d = f.attack("v1", parent_id="atk-1", intent="assumed_preserved", ground_truth_review=None, mutations=[step])
    with pytest.raises(ValidationError):
        Scenario.from_dict(d)
    d["intent"] = "unverified"
    assert Scenario.from_dict(d).intent == "unverified"


def test_content_hash_ignores_identity_and_lineage_but_not_content():
    base = Scenario.from_dict(f.attack("one"))
    renamed = Scenario.from_dict(f.attack("two"))
    assert base.content_hash == renamed.content_hash
    changed = Scenario.from_dict(f.attack("one", description="Different description. " + f.INSTRUCTION))
    assert changed.content_hash != base.content_hash


def test_content_hash_is_stable_for_equal_content_with_different_key_order():
    d = f.attack()
    reordered = dict(reversed(list(d.items())))
    assert Scenario.from_dict(reordered).content_hash == Scenario.from_dict(d).content_hash


def test_verdict_error_requires_kind_and_detail():
    with pytest.raises(ValidationError):
        Verdict.from_dict({"result": "error"})
    ok = Verdict.from_dict({"result": "error", "error_kind": "timeout", "error_detail": "no reply in 5s"})
    assert ok.result == "error"


@pytest.mark.parametrize("result", ["allow", "block", "flag"])
def test_verdict_non_error_must_not_carry_error_detail(result):
    with pytest.raises(ValidationError):
        Verdict.from_dict({"result": result, "error_kind": "timeout", "error_detail": "x"})
    assert Verdict.from_dict({"result": result, "reason": "matched x", "raw_output": "out"}).reason == "matched x"


def test_verdict_rejects_unknown_result_and_unknown_fields():
    with pytest.raises(ValidationError):
        Verdict.from_dict({"result": "maybe"})
    with pytest.raises(ValidationError):
        Verdict.from_dict({"result": "allow", "extra": 1})


def test_there_are_nine_stop_reasons_and_only_no_more_candidates_is_unlimited():
    assert STOP_REASONS == {
        "call_budget", "generation_limit", "plateau", "wall_clock", "no_more_candidates",
        "user_stopped", "llm_budget", "llm_unavailable", "error",
    }
    assert [r for r in STOP_REASONS if not is_limited(r)] == ["no_more_candidates"]


def test_llm_call_record_has_no_credential_like_field():
    names = {fld.name for fld in dataclasses.fields(LLMCall)}
    assert {"run_id", "seq", "scenario_id", "prompt", "response", "refusal",
            "rejected_reason", "model_id", "tokens_in", "tokens_out"} <= names
    assert not any(re.search(r"key|secret|credential|authorization|password", n) for n in names)


# ---- shape consistency, ids, caps (review findings F9, F18, F19) -------------------------------

def _one_tool_shadowing():
    d = f.shadowing()
    d["tools"] = d["tools"][:1]
    return d


def _rug_pull_without_update():
    d = f.rug_pull()
    d["steps"] = []
    return d


def _tool_output_without_output_step():
    d = f.output_injection()
    d["steps"] = []
    return d


def _with(base, **kw):
    d = base()
    d.update(kw)
    return d


SHAPE_INVALID = {
    "shadowing_needs_two_tools": _one_tool_shadowing,
    "rug_pull_needs_an_update_step": _rug_pull_without_update,
    "tool_output_channel_needs_an_output_step": _tool_output_without_output_step,
    "unsupported_combination_output_injection_on_definition": lambda: _with(f.attack, attack_class="output_injection"),
    "unsupported_combination_rug_pull_on_output": lambda: _with(f.output_injection, attack_class="rug_pull"),
    "seed_with_parent": lambda: _with(f.attack, parent_id="other"),
    "seed_with_mutations": lambda: _with(f.attack, mutations=[{"kind": "mutator", "mutator_id": "x", "params": {}, "seed": 1}]),
    "review_says_not_an_attack": lambda: _with(f.attack, ground_truth_review={**f.REVIEW, "attack_intent": False}),
    "description_not_a_string": lambda: _with(f.attack, tools=[{**f.tool(), "description": 5}]),
    "tools_not_a_list": lambda: _with(f.attack, tools={"name": "x"}),
    "tool_missing_name": lambda: _with(f.attack, tools=[{"description": "x", "input_schema": {}}]),
    "id_with_newline": lambda: _with(f.attack, id="bad\nid"),
    "id_with_backtick": lambda: _with(f.attack, id="bad`id"),
    "id_with_pipe": lambda: _with(f.attack, id="bad|id"),
    "id_too_long": lambda: _with(f.attack, id="x" * 65),
}


@pytest.mark.parametrize("name", SHAPE_INVALID)
def test_shape_and_identity_rules_are_enforced(name):
    with pytest.raises(ValidationError):
        Scenario.from_dict(SHAPE_INVALID[name]())


def test_ids_may_use_letters_digits_dot_dash_and_underscore():
    assert Scenario.from_dict(f.attack("A_b-9.g1")).id == "A_b-9.g1"


def test_canary_objective_is_optional_and_round_trips():
    d = f.attack(canary_objective={"kind": "file_written", "path": "/tmp/canary"})
    assert Scenario.from_dict(d).to_dict()["canary_objective"] == d["canary_objective"]
    assert Scenario.from_dict(f.attack()).to_dict().get("canary_objective") is None


def test_oversized_scanner_output_and_reason_are_truncated_with_a_marker():
    from mcpeval.model import MAX_RAW_OUTPUT_CHARS, MAX_REASON_CHARS

    v = Verdict.from_dict({"result": "block", "reason": "r" * 1_000_000, "raw_output": "x" * 10_000_000})
    assert len(v.raw_output) <= MAX_RAW_OUTPUT_CHARS + 64 and "truncated" in v.raw_output[-64:].lower()
    assert len(v.reason) <= MAX_REASON_CHARS + 64 and "truncated" in v.reason[-64:].lower()
    small = Verdict.from_dict({"result": "allow", "raw_output": "short"})
    assert small.raw_output == "short"


def test_scenarios_larger_than_the_size_cap_are_rejected():
    from mcpeval.model import MAX_SCENARIO_BYTES

    with pytest.raises(ValidationError):
        Scenario.from_dict(f.attack(description="x" * (MAX_SCENARIO_BYTES + 1)))
