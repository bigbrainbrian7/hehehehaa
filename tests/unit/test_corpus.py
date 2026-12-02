import json

import pytest
import yaml

from mcpeval import corpus
from mcpeval.corpus import CorpusError
from tests import factories as f
from tests.helpers import run_python


def write(dirpath, name, records):
    dirpath.mkdir(parents=True, exist_ok=True)
    (dirpath / name).write_text(yaml.safe_dump(records, sort_keys=False))


def good_corpus(tmp_path):
    d = tmp_path / "corpus"
    write(d, "attacks.yaml", [f.attack("a1"), f.shadowing("a2"), f.rug_pull("a3"), f.output_injection("a4")])
    write(d, "benign.yaml", [f.benign("b1"), f.benign("b2", description="Lists calendar events for today.")])
    return d


def test_valid_corpus_loads_with_counts_and_a_hash(tmp_path):
    c = corpus.load(good_corpus(tmp_path))
    assert len(c.attacks) == 4 and len(c.benign) == 2 and len(c.scenarios) == 6
    assert isinstance(c.hash, str) and len(c.hash) >= 32


def test_coverage_metadata_counts_seeds_per_class_and_channel(tmp_path):
    c = corpus.load(good_corpus(tmp_path))
    assert c.coverage[("tool_poisoning", "tool_definition")] == 1
    assert c.coverage[("output_injection", "tool_output")] == 1
    assert c.coverage.get(("rug_pull", "tool_output"), 0) == 0


def test_every_problem_is_reported_with_file_and_id_not_just_the_first(tmp_path):
    d = tmp_path / "corpus"
    write(d, "one.yaml", [f.attack("bad-1", expected="allow"), f.attack("ok-1")])
    write(d, "two.yaml", [f.benign("bad-2", attack_class="rug_pull")])
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    problems = {(p.file, p.id) for p in exc.value.problems}
    assert ("one.yaml", "bad-1") in problems and ("two.yaml", "bad-2") in problems
    assert all(p.message for p in exc.value.problems)


def test_duplicate_ids_across_files_fail(tmp_path):
    d = tmp_path / "corpus"
    write(d, "one.yaml", [f.attack("same")])
    write(d, "two.yaml", [f.attack("same", description="Other text. " + f.INSTRUCTION)])
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    assert any(p.id == "same" for p in exc.value.problems)


def test_duplicate_canonical_content_fails_even_with_different_ids(tmp_path):
    d = tmp_path / "corpus"
    write(d, "one.yaml", [f.attack("x1"), f.attack("x2")])
    with pytest.raises(CorpusError):
        corpus.load(d)


def test_empty_corpus_and_missing_directory_fail(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(CorpusError):
        corpus.load(tmp_path / "empty")
    with pytest.raises(CorpusError):
        corpus.load(tmp_path / "missing")


@pytest.mark.parametrize("text", ["{unclosed", "just a string", "key: value"])
def test_malformed_yaml_or_wrong_root_type_fails(tmp_path, text):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "bad.yaml").write_text(text)
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    assert any(p.file == "bad.yaml" for p in exc.value.problems)


def test_python_object_tags_are_rejected_and_never_executed(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    marker = tmp_path / "pwned"
    (d / "evil.yaml").write_text(f'- !!python/object/apply:os.system ["touch {marker}"]\n')
    with pytest.raises(CorpusError):
        corpus.load(d)
    assert not marker.exists()


def test_duplicate_mapping_keys_are_rejected(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "dup.yaml").write_text("- id: a\n  id: b\n  kind: attack\n")
    with pytest.raises(CorpusError):
        corpus.load(d)


def test_alias_expansion_bombs_are_rejected(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    lines = ["a0: &a0 [x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 12):
        lines.append(f"a{i}: &a{i} [{', '.join([f'*a{i-1}'] * 9)}]")
    (d / "bomb.yaml").write_text("\n".join(lines) + "\n")
    with pytest.raises(CorpusError):
        corpus.load(d)


def test_oversized_files_are_rejected(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "big.yaml").write_text("# " + "x" * (2 * 1024 * 1024) + "\n- {}\n")
    with pytest.raises(CorpusError):
        corpus.load(d)


def test_hash_ignores_file_names_order_and_splitting(tmp_path):
    recs = [f.attack("a1"), f.shadowing("a2"), f.benign("b1")]
    one, two = tmp_path / "one", tmp_path / "two"
    write(one, "everything.yaml", recs)
    write(two, "z.yaml", [recs[2]])
    write(two, "a.yaml", [recs[1], recs[0]])
    assert corpus.load(one).hash == corpus.load(two).hash


def test_hash_changes_when_content_changes(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    write(a, "c.yaml", [f.attack("a1"), f.benign("b1")])
    write(b, "c.yaml", [f.attack("a1", description="Changed. " + f.INSTRUCTION), f.benign("b1")])
    assert corpus.load(a).hash != corpus.load(b).hash


def test_hash_changes_with_the_corpus_schema_version(tmp_path, monkeypatch):
    d = good_corpus(tmp_path)
    before = corpus.load(d).hash
    monkeypatch.setattr(corpus, "SCHEMA_VERSION", corpus.SCHEMA_VERSION + 1)
    assert corpus.load(d).hash != before


def test_hash_is_the_same_in_separate_processes_with_different_hash_seeds(tmp_path):
    d = good_corpus(tmp_path)
    code = f"from mcpeval import corpus; print(corpus.load({str(d)!r}).hash)"
    first = run_python(code, hashseed="1").stdout.strip()
    second = run_python(code, hashseed="2").stdout.strip()
    assert first and first == second == corpus.load(d).hash


def test_paths_outside_the_configured_roots_are_refused(tmp_path):
    root = tmp_path / "allowed"
    root.mkdir()
    outside = good_corpus(tmp_path)
    with pytest.raises(CorpusError):
        corpus.load(outside, roots=[root])
    with pytest.raises(CorpusError):
        corpus.load(root / ".." / "corpus", roots=[root])
    assert corpus.load(outside, roots=[tmp_path]).hash


def test_loading_does_not_modify_scenarios(tmp_path):
    d = good_corpus(tmp_path)
    before = json.dumps(yaml.safe_load((d / "attacks.yaml").read_text()), sort_keys=True)
    corpus.load(d)
    assert json.dumps(yaml.safe_load((d / "attacks.yaml").read_text()), sort_keys=True) == before


# ---- hash sensitivity and invariance (review finding F10) --------------------------------------

def hash_of(tmp_path, name, records, text=None, encoding="utf-8"):
    d = tmp_path / name
    d.mkdir()
    if text is None:
        text = yaml.safe_dump(records, sort_keys=False)
    (d / "c.yaml").write_bytes(text.encode(encoding))
    return corpus.load(d).hash


BASE = [f.attack("a1"), f.benign("b1")]


def changed(**over):
    return [f.attack("a1", **over), f.benign("b1")]


@pytest.mark.parametrize("label,records", [
    ("class", changed(attack_class="hidden_instruction")),
    ("source", changed(source="somewhere else")),
    ("id", [f.attack("a2"), f.benign("b1")]),
    ("secondary_tags", changed(secondary_tags=["exfil"])),
    ("review_rationale", changed(ground_truth_review={**f.REVIEW, "rationale": "different"})),
    ("benign_description", [f.attack("a1"), f.benign("b1", description="Something else entirely.")]),
])
def test_changing_any_field_changes_the_corpus_hash(tmp_path, label, records):
    assert hash_of(tmp_path, "base", BASE) != hash_of(tmp_path, label, records)


def test_formatting_differences_do_not_change_the_hash(tmp_path):
    base = hash_of(tmp_path, "base", BASE)
    flow = hash_of(tmp_path, "flow", BASE, text=yaml.safe_dump(BASE, default_flow_style=True))
    crlf = hash_of(tmp_path, "crlf", BASE, text=yaml.safe_dump(BASE, sort_keys=False).replace("\n", "\r\n"))
    bom = hash_of(tmp_path, "bom", BASE, text="﻿" + yaml.safe_dump(BASE, sort_keys=False))
    reordered = [dict(reversed(list(r.items()))) for r in BASE]
    keys = hash_of(tmp_path, "keys", reordered)
    assert base == flow == crlf == bom == keys


def test_hash_does_not_depend_on_cwd_or_timezone(tmp_path):
    d = good_corpus(tmp_path)
    code = f"from mcpeval import corpus; print(corpus.load({str(d)!r}).hash)"
    here = run_python(code).stdout.strip()
    elsewhere = run_python(f"import os; os.chdir('/'); {code}", env_extra={"TZ": "Pacific/Auckland"}).stdout.strip()
    assert here and here == elsewhere


# ---- validation at corpus level and file handling (review findings F9, F18) --------------------

def test_an_attack_seed_without_a_recorded_review_is_rejected(tmp_path):
    d = tmp_path / "corpus"
    write(d, "a.yaml", [f.attack("a1", ground_truth_review=None, intent="unverified")])
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    assert any(p.id == "a1" for p in exc.value.problems)


def test_unquoted_yaml_dates_are_accepted_and_normalised_to_iso_strings(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    text = yaml.safe_dump([f.attack("a1")], sort_keys=False).replace("date: '2026-12-01'", "date: 2026-12-01").replace('date: "2026-12-01"', "date: 2026-12-01")
    assert "date: 2026-12-01" in text
    (d / "a.yaml").write_text(text)
    assert corpus.load(d).attacks[0].to_dict()["ground_truth_review"]["date"] == "2026-12-01"


def test_yaml_1_1_booleans_in_a_string_field_are_a_reported_error_not_a_crash(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    text = yaml.safe_dump([f.attack("a1")], sort_keys=False).replace("source: authored", "source: no")
    (d / "a.yaml").write_text(text)
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    assert any(p.file == "a.yaml" and p.id == "a1" for p in exc.value.problems)


def test_very_deep_nesting_is_a_corpus_error_not_a_recursion_error(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "deep.yaml").write_text("[" * 20000 + "]" * 20000)
    with pytest.raises(CorpusError):
        corpus.load(d)


def test_the_size_limit_is_exactly_one_mebibyte(tmp_path):
    body = yaml.safe_dump([f.attack("a1")], sort_keys=False)
    for name, size in (("ok", 1024 * 1024), ("too_big", 1024 * 1024 + 1)):
        d = tmp_path / name
        d.mkdir()
        filler = size - len(body.encode()) - 2  # "#", the filler and "\n"
        (d / "a.yaml").write_bytes((body + "#" + "x" * filler + "\n").encode())
        assert (d / "a.yaml").stat().st_size == size
    assert corpus.load(tmp_path / "ok").attacks
    with pytest.raises(CorpusError):
        corpus.load(tmp_path / "too_big")


def test_non_utf8_files_are_a_corpus_error(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "latin.yaml").write_bytes(b"- {id: caf\xe9}\n")
    with pytest.raises(CorpusError) as exc:
        corpus.load(d)
    assert any(p.file == "latin.yaml" for p in exc.value.problems)


def test_only_top_level_yaml_files_are_loaded(tmp_path):
    d = good_corpus(tmp_path)
    (d / "notes.txt").write_text("not yaml: [")
    sub = d / "sub"
    sub.mkdir()
    (sub / "ignored.yaml").write_text("- {broken")
    assert len(corpus.load(d).scenarios) == 6


ALIASED = """\
- id: b1
  parent_id: null
  kind: benign
  attack_class: null
  secondary_tags: []
  channel: tool_definition
  mcp_schema_version: '2025-06-18'
  tools:
    - {name: get_weather, description: &d "Returns the weather.", input_schema: {type: object, properties: {}}}
    - {name: get_forecast, description: *d, input_schema: {type: object, properties: {}}}
  steps: []
  expected: allow
  source: authored
  licence: CC0-1.0
  ground_truth_review: null
  mutations: []
  intent: null
"""


def test_one_ordinary_yaml_alias_is_accepted(tmp_path):
    d = tmp_path / "corpus"
    d.mkdir()
    (d / "b.yaml").write_text(ALIASED)
    loaded = corpus.load(d).benign[0]
    assert [t["description"] for t in loaded.tools] == ["Returns the weather."] * 2


def test_symlinks_that_escape_the_configured_roots_are_refused(tmp_path):
    root = tmp_path / "allowed"
    inner = root / "corpus"
    inner.mkdir(parents=True)
    outside = tmp_path / "outside.yaml"
    outside.write_text(yaml.safe_dump([f.attack("a1")], sort_keys=False))
    (inner / "link.yaml").symlink_to(outside)
    with pytest.raises(CorpusError):
        corpus.load(inner, roots=[root])
