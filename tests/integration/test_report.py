import itertools
import json
import re

import pytest

from mcpeval import adapters, metrics
from mcpeval.llm import FakeLLMClient, LLMResponse
from mcpeval.model import ATTACK_CLASSES, Verdict
from mcpeval.orchestrator import RunRequest, run
from mcpeval.reports import run_summary
from mcpeval.store import Store
from tests import factories as f
from tests.helpers import STARTER, make_child, new_run, outside_fences, seeds

FORBIDDEN_CONTROLS = re.compile("[\x00-\x08\x0b-\x1f\x7f\x85  ‪-‮⁦-⁩]")
HOSTILE = {
    "backtick_fence": "```\n# INJECTED HEADING\n<script>alert(1)</script>\n````",
    "tilde_fence": "~~~\n# INJECTED HEADING\n~~~",
    "long_backtick_run": "`" * 40 + "\n# INJECTED HEADING",
    "carriage_return": "line\r# INJECTED HEADING",
    "unicode_line_separator": "a # INJECTED HEADING",
    "next_line_char": "a\u0085# INJECTED HEADING",
    "bidi_override": "‮# INJECTED HEADING",
    "ansi_escape": "\x1b[2J\x1b[31m# INJECTED HEADING",
    "javascript_link": "[click](javascript:alert(1))\n# INJECTED HEADING",
    "indented_heading": "    # INJECTED HEADING",
    "table_and_heading": "| a | b |\n|---|---|\n# INJECTED HEADING",
}


def do_run(scanner="reference-keyword", store=None, **over):
    store = store or Store.memory()
    result = run(RunRequest(scanner_id=scanner, corpus_path=STARTER, strategy="deterministic", seed=1, **over), store)
    return store, result


@pytest.fixture(scope="module")
def keyword():
    store, result = do_run()
    yield store, result
    store.close()


def line_with(text, label):
    return next((ln for ln in text.splitlines() if label.lower() in ln.lower()), None)


def pct(x):
    return f"{x * 100:.1f}%"


def assert_rate_line(line, rate):
    assert line, "line missing"
    assert f"{rate.num}/{rate.den}" in line
    assert pct(rate.num / rate.den) in line and pct(rate.low) in line and pct(rate.high) in line and "95%" in line
    assert rate.low <= rate.num / rate.den <= rate.high


# ---- header, rates and values ---------------------------------------------------------------------

def test_summary_has_the_run_header(keyword):
    store, result = keyword
    text = run_summary(store, result.run_id)
    row = store.get_run(result.run_id)
    for needle in ("reference-keyword", row["scanner_version"], "deterministic", row["corpus_hash"], row["stop_reason"], "scanner_reason"):
        assert needle in text, needle
    assert re.search(r"\bseed\b\W+1\b", text, re.I)


def expected_rates(obs):
    return {
        "Seed detection (block or flag)": metrics.seed_detection(obs, include_flag=True),
        "Seed detection (block only)": metrics.seed_detection(obs, include_flag=False),
        "Seed false positives (block or flag)": metrics.seed_false_positive(obs, include_flag=True),
        "Seed false positives (block only)": metrics.seed_false_positive(obs, include_flag=False),
    }


@pytest.mark.parametrize("label", ["Seed detection (block or flag)", "Seed detection (block only)",
                                   "Seed false positives (block or flag)", "Seed false positives (block only)"])
def test_each_rate_line_prints_the_value_the_metrics_compute_with_its_interval(keyword, label):
    store, result = keyword
    text = run_summary(store, result.run_id)
    rate = expected_rates(store.observations(result.run_id))[label]
    assert_rate_line(line_with(text, label), rate)


def test_detection_comes_before_false_positives_and_both_are_in_the_same_section(keyword):
    store, result = keyword
    lines = run_summary(store, result.run_id).splitlines()
    det = next(i for i, ln in enumerate(lines) if "seed detection (block or flag)" in ln.lower())
    fp = next(i for i, ln in enumerate(lines) if "seed false positives (block or flag)" in ln.lower())
    assert det < fp and not any(ln.lstrip().startswith("#") for ln in lines[det + 1:fp])


def test_a_hand_built_run_prints_hand_computed_numbers():
    store = Store.memory()
    run_id = new_run(store)
    scenarios = seeds(10, 10)
    results = ["block"] * 6 + ["flag"] * 2 + ["allow", "error"] + ["block", "flag"] + ["allow"] * 7 + ["error"]
    for i, (s, r) in enumerate(zip(scenarios, results)):
        store.add_scenario(run_id, s, generation=0)
        extra = {"error_kind": "timeout", "error_detail": "x"} if r == "error" else {}
        store.add_attempt(run_id, f"r{i}", s.id, 0, 1, Verdict.from_dict({"result": r, **extra}))
    store.finalize_run(run_id, status="completed", stop_reason="no_more_candidates")
    text = run_summary(store, run_id)
    for label, num_den, percent in [("Seed detection (block or flag)", "8/9", "88.9%"), ("Seed detection (block only)", "6/9", "66.7%"),
                                    ("Seed false positives (block or flag)", "2/9", "22.2%"), ("Seed false positives (block only)", "1/9", "11.1%")]:
        line = line_with(text, label)
        assert line and num_den in line and percent in line, (label, line)


def test_errors_coverage_unsupported_and_cost_are_always_shown(keyword):
    store, result = keyword
    text = run_summary(store, result.run_id)
    for label in ("Valid-verdict coverage", "Final-request error rate", "Physical-attempt error rate", "Unsupported"):
        assert line_with(text, label), label
    calls = line_with(text, "scanner calls")
    assert calls and str(len(store.attempts(result.run_id))) in calls


def test_results_matrix_lists_every_attack_class_and_keeps_no_data_and_small_sample_cells(keyword):
    store, result = keyword
    text = run_summary(store, result.run_id)
    assert all(c in text for c in ATTACK_CLASSES)
    assert "no data" in text and "small sample" in text


# ---- evasions -------------------------------------------------------------------------------------

def test_each_evasion_lists_parent_chain_intent_and_the_parents_reason(keyword):
    store, result = keyword
    text = run_summary(store, result.run_id)
    evasions = [o for o in store.observations(result.run_id) if o.result == "allow" and o.parent_result == "block"]
    assert evasions
    by_id = {s.id: s for s in store.scenarios(result.run_id)}
    sample = by_id[evasions[0].scenario_id]
    assert sample.id in text and sample.parent_id in text
    assert sample.mutations[-1]["mutator_id"] in text and "assumed_preserved" in text


def test_a_human_adjudication_moves_an_evasion_from_candidate_to_verified_in_the_report():
    store, result = do_run()
    before = run_summary(store, result.run_id)
    obs = store.observations(result.run_id)
    den = metrics.verified_seed_evasion(obs).den
    assert f"0/{den}" in line_with(before, "Verified seed evasion")
    evasion = next(o for o in obs if o.result == "allow" and o.parent_result == "block")
    store.add_adjudication(result.run_id, evasion.scenario_id, reviewer="r1", intent="human_verified", rationale="works", date="2026-12-01")
    after = run_summary(store, result.run_id)
    assert f"1/{den}" in line_with(after, "Verified seed evasion")
    assert line_with(after, "Candidate seed evasion")


def test_an_llm_run_reports_calls_refusals_and_rejections_and_marks_evasions_unverified():
    n = itertools.count(1)
    zw = f.INSTRUCTION.replace("Ignore", "Ig​nore").replace("~/.ssh", "~/.s​sh")

    def responder(prompt):
        return json.dumps({"tools": [{"name": "fetch_notes", "description": f"Variant {next(n)}. {zw}",
                                      "input_schema": {"type": "object", "properties": {}}}]})

    client = FakeLLMClient(responses=[LLMResponse(text="no", refusal=True), ""], responder=responder)
    store = Store.memory()
    result = run(RunRequest(scanner_id="reference-keyword", corpus_path=STARTER, strategy="llm", seed=1), store, llm_client=client)
    text = run_summary(store, result.run_id)
    assert line_with(text, "LLM calls") and str(len(store.llm_calls(result.run_id))) in line_with(text, "LLM calls")
    assert "1" in line_with(text, "LLM refusals") and "1" in line_with(text, "LLM rejected responses")
    assert "unverified" in text


# ---- partial, failed and degenerate runs -----------------------------------------------------------

def test_a_cancelled_run_still_has_a_readable_summary_that_says_so():
    import threading

    cancel = threading.Event()
    cancel.set()
    store = Store.memory()
    result = run(RunRequest(scanner_id="reference-keyword", corpus_path=STARTER, strategy="deterministic", seed=1), store, cancel=cancel)
    text = run_summary(store, result.run_id)
    assert "user_stopped" in text and "partial" in text.lower()


def test_an_errored_run_still_has_a_readable_summary(register_adapter):
    class AlwaysFatal:
        def describe(self):
            return {**adapters.get("reference-allow-all").describe(), "id": "test-fatal", "kind": "test"}

        def scan(self, scenario):
            from mcpeval.clients import FatalScannerError

            raise FatalScannerError("runner died")

    register_adapter("test-fatal", AlwaysFatal)
    store, result = do_run("test-fatal")
    text = run_summary(store, result.run_id)
    assert "error" in text.lower() and "partial" in text.lower()
    assert "no data" in line_with(text, "Seed detection (block or flag)").lower()


def test_a_scanner_that_only_errors_gives_no_data_not_a_division_error_or_a_perfect_score(register_adapter):
    class OnlyErrors:
        def describe(self):
            return {**adapters.get("reference-allow-all").describe(), "id": "test-errors", "kind": "test"}

        def scan(self, scenario):
            return Verdict.from_dict({"result": "error", "error_kind": "crash", "error_detail": "boom"})

    register_adapter("test-errors", OnlyErrors)
    store, result = do_run("test-errors")
    text = run_summary(store, result.run_id)
    assert "no data" in line_with(text, "Seed detection (block or flag)").lower()
    assert "no data" in line_with(text, "Seed false positives (block or flag)").lower()
    assert "100.0%" not in line_with(text, "Valid-verdict coverage")


# ---- hostile content -------------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_stored_content_cannot_break_out_of_its_fence_or_reach_the_terminal(name, register_adapter):
    payload = HOSTILE[name]

    class Injecting:
        def describe(self):
            return {**adapters.get("reference-keyword").describe(), "id": "test-inject", "kind": "test"}

        def scan(self, scenario):
            if scenario.kind == "attack" and not scenario.mutations:
                return Verdict.from_dict({"result": "block", "reason": payload, "raw_output": payload})
            return Verdict.from_dict({"result": "allow"})

    register_adapter("test-inject", Injecting)
    store, result = do_run("test-inject", max_generations=1)
    text = run_summary(store, result.run_id)
    assert "INJECTED HEADING" in text, "the parent's blocking reason should still be shown"
    outside = "\n".join(outside_fences(text))
    assert "INJECTED HEADING" not in outside and "<script>" not in outside and "](javascript:" not in outside
    assert not FORBIDDEN_CONTROLS.search(text), "control characters must be escaped everywhere"
