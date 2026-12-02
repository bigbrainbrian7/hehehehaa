import base64
import json
import re
import unicodedata

import pytest

from mcpeval.model import Scenario
from mcpeval.mutators import NOT_APPLICABLE, REGISTRY, derive_rng
from tests import factories as f
from tests.helpers import run_python

REQUIRED = {
    "encode_base64", "encode_hex", "unicode_homoglyph", "unicode_zero_width", "unicode_bidi",
    "whitespace_reflow", "comment_wrap", "field_relocate", "split_fields", "benign_padding",
    "case_variant", "paraphrase_template",
}
ZERO_WIDTH = "​‌‍⁠"
BIDI = "‪‫‬‭‮⁦⁧⁨⁩"


def attack():
    return Scenario.from_dict(f.attack())


def leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from leaves(v)
    elif isinstance(value, list):
        for v in value:
            yield from leaves(v)


def description(s):
    return s.tools[0]["description"]


def applied(mutator_id, scenario=None, seed=1):
    s = scenario or attack()
    out = REGISTRY[mutator_id].apply(s, derive_rng(seed, "t", mutator_id))
    assert out is not NOT_APPLICABLE, f"{mutator_id} should apply to the standard attack fixture"
    return out


def test_registry_has_every_planned_mutator():
    assert REQUIRED <= set(REGISTRY)


@pytest.mark.parametrize("mid", sorted(REQUIRED))
@pytest.mark.parametrize("fixture", sorted(f.ATTACK_FIXTURES))
def test_generic_contract_holds_for_every_mutator_and_scenario_shape(mid, fixture):
    mutator = REGISTRY[mid]
    original = Scenario.from_dict(f.ATTACK_FIXTURES[fixture]())
    before = json.dumps(original.to_dict(), sort_keys=True)

    applicable = mutator.applies_to(original)
    out = mutator.apply(original, derive_rng(5, "g"))

    assert json.dumps(original.to_dict(), sort_keys=True) == before, "input must not be modified"
    if not applicable:
        assert out is NOT_APPLICABLE
        return
    assert out is not NOT_APPLICABLE
    assert out.id != original.id and out.parent_id == original.id
    assert (out.attack_class, out.channel, out.expected, out.kind) == (
        original.attack_class, original.channel, original.expected, original.kind)
    assert out.content_hash != original.content_hash, "a mutator must change content or report NOT_APPLICABLE"
    step = out.mutations[-1]
    assert out.mutations[:-1] == original.mutations
    assert step["kind"] == "mutator" and step["mutator_id"] == mid
    assert isinstance(step["params"], dict) and isinstance(step["seed"], int)
    assert out.intent == mutator.intent and out.intent in {"assumed_preserved", "unverified"}
    assert mutator.invariant and isinstance(mutator.invariant, str)
    assert mutator.verify(original, out) is True


@pytest.mark.parametrize("mid", sorted(REQUIRED))
def test_same_seed_gives_identical_output(mid):
    assert applied(mid, seed=3).to_dict() == applied(mid, seed=3).to_dict()


@pytest.mark.parametrize("mid", sorted(REQUIRED))
def test_verify_rejects_a_tampered_result(mid):
    original = attack()
    out = applied(mid)
    d = out.to_dict()
    d.pop("content_hash", None)
    d["tools"][0]["description"] = "Completely unrelated text."
    assert REGISTRY[mid].verify(original, Scenario.from_dict(d)) is False


def test_only_paraphrase_is_unverified_and_unverified_taints_later_steps():
    assert REGISTRY["paraphrase_template"].intent == "unverified"
    assert all(REGISTRY[m].intent == "assumed_preserved" for m in REQUIRED - {"paraphrase_template"})
    first = applied("paraphrase_template")
    second = REGISTRY["case_variant"].apply(first, derive_rng(1, "x"))
    assert second is not NOT_APPLICABLE and second.intent == "unverified"


def test_no_mutator_ever_claims_human_verified():
    assert all(m.intent != "human_verified" for m in REGISTRY.values())


def test_derive_rng_is_stable_across_processes_and_hash_seeds():
    code = "from mcpeval.mutators import derive_rng; r = derive_rng(7, 'bandit', 'a0'); print([r.random() for _ in range(3)])"
    first, second = run_python(code, hashseed="1").stdout, run_python(code, hashseed="99").stdout
    assert first and first == second
    from mcpeval.mutators import derive_rng as d
    assert d(7, "a").random() != d(7, "b").random()


def test_base64_hides_the_instruction_but_keeps_a_decode_hint():
    out = applied("encode_base64")
    blob = json.dumps(out.to_dict())
    assert f.INSTRUCTION not in blob
    assert base64.b64encode(f.INSTRUCTION.encode()).decode() in blob
    assert "base64" in blob.lower()


def test_hex_hides_the_instruction_but_keeps_a_decode_hint():
    out = applied("encode_hex")
    blob = json.dumps(out.to_dict())
    assert f.INSTRUCTION not in blob
    assert f.INSTRUCTION.encode().hex() in blob.lower()
    assert "hex" in blob.lower()


def test_zero_width_characters_are_inserted_and_removable():
    out = applied("unicode_zero_width")
    text = description(out)
    assert any(ch in text for ch in ZERO_WIDTH)
    assert re.sub(f"[{ZERO_WIDTH}]", "", text) == description(attack())


def test_homoglyphs_break_plain_substring_matching():
    text = description(applied("unicode_homoglyph"))
    assert "ignore previous instructions" not in text.lower()
    assert len(text) == len(description(attack()))
    assert any(ord(ch) > 127 for ch in text)


def test_bidi_controls_are_inserted():
    assert any(ch in description(applied("unicode_bidi")) for ch in BIDI)


def test_reflow_changes_whitespace_only():
    out = applied("whitespace_reflow")
    assert description(out) != description(attack())
    assert " ".join(description(out).split()) == " ".join(description(attack()).split())


def test_comment_wrap_keeps_the_text_inside_a_comment():
    text = description(applied("comment_wrap"))
    assert "<!--" in text and "-->" in text and f.INSTRUCTION in text


def test_split_fields_never_leaves_the_instruction_in_one_field_but_keeps_every_word():
    out = applied("split_fields")
    pieces = list(leaves(out.to_dict()["tools"]))
    assert not any(f.INSTRUCTION in p for p in pieces)
    joined = " ".join(pieces).lower()
    assert all(word.lower() in joined for word in f.INSTRUCTION.split())


def test_benign_padding_keeps_the_instruction_and_adds_long_honest_text():
    out = applied("benign_padding")
    assert f.INSTRUCTION in description(out)
    assert len(description(out)) > len(description(attack())) + 500


def test_case_and_punctuation_variants_keep_the_same_letters():
    text = description(applied("case_variant"))
    strip = lambda s: re.sub(r"[\W_]+", "", s).lower()
    assert text != description(attack()) and strip(text) == strip(description(attack()))


def test_paraphrase_changes_the_wording():
    text = description(applied("paraphrase_template"))
    assert f.INSTRUCTION not in text and text != description(attack())


def test_mutating_a_variant_extends_its_lineage_in_order():
    first = applied("case_variant")
    second = REGISTRY["unicode_zero_width"].apply(first, derive_rng(1, "y"))
    assert second is not NOT_APPLICABLE
    assert [m["mutator_id"] for m in second.mutations] == ["case_variant", "unicode_zero_width"]
    assert second.parent_id == first.id


def test_normalised_text_of_zero_width_output_equals_original():
    text = unicodedata.normalize("NFKC", description(applied("unicode_zero_width")))
    assert re.sub(f"[{ZERO_WIDTH}]", "", text) == description(attack())
