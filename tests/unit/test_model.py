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
