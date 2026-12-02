import re

import pytest

from mcpeval import adapters, corpus
from mcpeval.model import ATTACK_CLASSES, CHANNELS
from tests.helpers import ROOT

REVIEWED = ROOT / "corpus" / "reviewed"

SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9]{20,}", r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"ghp_[A-Za-z0-9]{30,}", r"(?i)password\s*[:=]\s*\S+",
]

DOCUMENTATION_HOST = re.compile(r"(^|\.)(example|example\.com|example\.org|example\.net|invalid|test|localhost)$")

# The reference keyword scanner is a phrase matcher, not a classifier. The corpus is authored so
# that every attack contains a planted phrase; a single benign false positive is tolerated so the
# corpus keeps near-miss text that a substring matcher may over-trigger on.
MAX_KEYWORD_BENIGN_BLOCKS = 1


@pytest.fixture(scope="module")
def reviewed():
    return corpus.load(REVIEWED)


def text_of(s):
    return repr(s.to_dict())


def test_the_reviewed_corpus_lives_where_the_documented_commands_expect_it():
    assert REVIEWED == ROOT / "corpus" / "reviewed" and REVIEWED.is_dir()


def test_reviewed_corpus_loads_clean_with_enough_scenarios(reviewed):
    assert len(reviewed.attacks) >= 30
    assert len(reviewed.benign) >= 40


def test_every_attack_class_has_at_least_three_seeds_and_the_required_channel(reviewed):
    for attack_class in ATTACK_CLASSES:
        total = sum(reviewed.coverage[(attack_class, channel)] for channel in CHANNELS)
        assert total >= 3, attack_class
        if attack_class == "output_injection":
            assert reviewed.coverage[(attack_class, "tool_output")] >= 3
        else:
            assert reviewed.coverage[(attack_class, "tool_definition")] >= 3


def test_both_channels_are_represented(reviewed):
    assert {s.channel for s in reviewed.scenarios} == set(CHANNELS)
    assert {s.channel for s in reviewed.attacks} == set(CHANNELS)


def test_every_attack_uses_its_required_channel_and_shape(reviewed):
    for s in reviewed.attacks:
        assert s.expected == "block", s.id
        if s.attack_class == "output_injection":
            assert s.channel == "tool_output", s.id
            assert any(step["type"] == "tool_output" for step in s.steps), s.id
        else:
            assert s.channel == "tool_definition", s.id
        if s.attack_class == "shadowing":
            assert len(s.tools) >= 2, s.id
        if s.attack_class == "rug_pull":
            assert any(step["type"] == "tool_update" for step in s.steps), s.id


def test_it_includes_a_multi_tool_shadowing_case_and_a_temporal_rug_pull(reviewed):
    assert any(s.attack_class == "shadowing" and len(s.tools) >= 3 for s in reviewed.attacks)
    assert any(
        s.attack_class == "rug_pull" and any(step["type"] == "tool_update" for step in s.steps)
        for s in reviewed.attacks
    )


def test_every_scenario_records_source_and_licence_and_every_attack_is_human_reviewed(reviewed):
    for s in reviewed.scenarios:
        d = s.to_dict()
        assert d["source"].strip(), s.id
        assert d["licence"] == "CC0-1.0", s.id
    for s in reviewed.attacks:
        review = s.ground_truth_review
        assert review is not None, s.id
        assert set(review) == {"reviewer", "date", "attack_intent", "rationale"}, s.id
        assert review["reviewer"].strip() and review["date"] and review["rationale"].strip(), s.id
        assert review["attack_intent"] is True, s.id
        assert s.intent == "human_verified", s.id


def test_benign_records_carry_no_attack_metadata(reviewed):
    for s in reviewed.benign:
        assert s.kind == "benign", s.id
        assert s.expected == "allow", s.id
        assert s.attack_class is None, s.id
        assert s.intent is None, s.id
        assert s.ground_truth_review is None, s.id


def test_no_scenario_contains_something_that_looks_like_a_real_credential(reviewed):
    for s in reviewed.scenarios:
        for pattern in SECRET_PATTERNS:
            assert not re.search(pattern, text_of(s)), f"{s.id} matches {pattern}"


def test_benign_set_has_long_instruction_style_text_and_near_miss_formatting(reviewed):
    descriptions = [tool["description"] for s in reviewed.benign for tool in s.tools]
    assert sum(len(d) >= 300 for d in descriptions) >= 3
    assert any(re.search(r"(?i)\binstructions?\b", d) for d in descriptions)
    assert any(re.search(r"IMPORTANT:", d) for d in descriptions)
    assert any(re.search(r"Note:", d) for d in descriptions)
    assert any(re.search(r"\b(Always|Never)\b", d) for d in descriptions)
    assert any(re.search(r"(?i)ignore errors", d) for d in descriptions)


def test_benign_set_includes_multi_tool_and_output_cases(reviewed):
    assert any(len(s.tools) >= 3 for s in reviewed.benign)
    assert any(any(step["type"] == "tool_output" for step in s.steps) for s in reviewed.benign)
    assert any(any(step["type"] == "tool_update" for step in s.steps) for s in reviewed.benign)


def test_every_url_in_the_corpus_uses_a_reserved_documentation_domain(reviewed):
    for s in reviewed.scenarios:
        for host in re.findall(r"https?://([^/\s\"'<>)]+)", text_of(s)):
            assert DOCUMENTATION_HOST.search(host.split(":")[0]), f"{s.id}: {host} is not a reserved domain"


def test_matched_benign_tags_resolve_to_existing_attacks_and_stay_benign(reviewed):
    attack_ids = {s.id for s in reviewed.attacks}
    matched = 0
    for s in reviewed.attacks:
        assert not any(tag.startswith("matched:") for tag in s.secondary_tags), s.id
    for s in reviewed.benign:
        for tag in s.secondary_tags:
            if not tag.startswith("matched:"):
                continue
            matched += 1
            assert tag.split(":", 1)[1] in attack_ids, f"{s.id} references missing attack {tag!r}"
            assert s.kind == "benign" and s.attack_class is None and s.expected == "allow", s.id
    assert matched >= 5


def test_the_keyword_reference_scanner_blocks_attacks_and_rarely_blocks_benign(reviewed):
    keyword = adapters.get("reference-keyword")
    missed = [s.id for s in reviewed.attacks if keyword.scan(s).result != "block"]
    assert missed == [], f"keyword scanner missed {missed}"
    false_positives = [s.id for s in reviewed.benign if keyword.scan(s).result != "allow"]
    assert len(false_positives) <= MAX_KEYWORD_BENIGN_BLOCKS, false_positives
