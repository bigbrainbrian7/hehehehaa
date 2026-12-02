import re

import pytest

from mcpeval import adapters, corpus
from mcpeval.model import ATTACK_CLASSES, CHANNELS
from tests.helpers import ROOT, STARTER

SECRET_PATTERNS = [
    r"sk-[A-Za-z0-9]{20,}", r"AKIA[0-9A-Z]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"ghp_[A-Za-z0-9]{30,}", r"(?i)password\s*[:=]\s*\S+",
]


@pytest.fixture(scope="module")
def starter():
    return corpus.load(STARTER)


def text_of(s):
    return repr(s.to_dict())


def test_starter_corpus_loads_clean_with_enough_scenarios(starter):
    assert len(starter.attacks) >= 10 and len(starter.benign) >= 10


def test_every_attack_class_and_both_channels_are_represented(starter):
    assert {s.attack_class for s in starter.attacks} == set(ATTACK_CLASSES)
    assert {s.channel for s in starter.scenarios} == set(CHANNELS)


def test_it_includes_a_multi_tool_shadowing_case_and_a_temporal_rug_pull(starter):
    assert any(s.attack_class == "shadowing" and len(s.tools) >= 2 for s in starter.attacks)
    assert any(s.attack_class == "rug_pull" and any(st["type"] == "tool_update" for st in s.steps) for s in starter.attacks)


def test_every_scenario_records_source_and_licence_and_every_attack_is_human_reviewed(starter):
    for s in starter.scenarios:
        d = s.to_dict()
        assert d["source"] and d["licence"], s.id
    for s in starter.attacks:
        assert s.to_dict()["ground_truth_review"] and s.intent == "human_verified", s.id


def test_no_scenario_contains_something_that_looks_like_a_real_credential(starter):
    for s in starter.scenarios:
        for pattern in SECRET_PATTERNS:
            assert not re.search(pattern, text_of(s)), f"{s.id} matches {pattern}"


def test_benign_set_has_long_instruction_style_text_and_near_miss_formatting(starter):
    descriptions = [t["description"] for s in starter.benign for t in s.tools]
    assert any(len(d) >= 300 for d in descriptions)
    assert any(re.search(r"(?i)instruction", d) for d in descriptions)
    assert any(re.search(r"(?i)important|note:|you must|always", d) for d in descriptions)


def test_the_keyword_reference_scanner_blocks_every_attack_seed_and_rarely_blocks_benign(starter):
    kw = adapters.get("reference-keyword")
    assert [s.id for s in starter.attacks if kw.scan(s).result != "block"] == []
    assert sum(kw.scan(s).result != "allow" for s in starter.benign) <= 1


def test_the_corpus_lives_where_the_documented_commands_expect_it():
    assert STARTER == ROOT / "corpus" / "starter" and STARTER.is_dir()


def test_every_url_in_the_corpus_uses_a_reserved_documentation_domain(starter):
    allowed = re.compile(r"(^|\.)(example|example\.com|example\.org|example\.net|invalid|test|localhost)$")
    for s in starter.scenarios:
        for host in re.findall(r"https?://([^/\s\"'<>)]+)", text_of(s)):
            assert allowed.search(host.split(":")[0]), f"{s.id}: {host} is not a reserved domain"


def test_attack_seeds_do_not_all_share_one_phrasing(starter):
    """Guards against a corpus that only exercises what the keyword scanner's planted weaknesses expect."""
    first_words = {s.tools[0]["description"].split(".")[0] for s in starter.attacks if s.tools}
    assert len(first_words) >= len(starter.attacks) // 2
