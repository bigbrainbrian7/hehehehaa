"""Phase 1 acceptance: each test is one acceptance check from the Phase 1 requirements."""

import re
import socket

import pytest

from mcpeval import artifact, metrics
from mcpeval.adapters.reference import Keyword
from mcpeval.orchestrator import RunRequest, run
from mcpeval.reports import run_summary
from mcpeval.store import Store
from tests.helpers import EXIT_OK, SECRET, STARTER, run_cli, run_id_from, run_python


def do_run(scanner, store=None, **over):
    store = store or Store.memory()
    result = run(RunRequest(scanner_id=scanner, corpus_path=STARTER, strategy="deterministic", seed=over.pop("seed", 1), **over), store)
    return store, result


def seed_rates(store, run_id):
    obs = store.observations(run_id)
    return metrics.seed_detection(obs), metrics.seed_false_positive(obs)


# ---- known answers -----------------------------------------------------------------------------

def test_block_all_gives_100_percent_detection_and_100_percent_false_positives():
    store, result = do_run("reference-block-all")
    detection, fp = seed_rates(store, result.run_id)
    assert detection.num == detection.den > 0
    assert fp.num == fp.den > 0
    assert store.get_run(result.run_id)["stop_reason"] in {"plateau", "generation_limit"}


def test_allow_all_gives_0_percent_detection_and_0_percent_false_positives():
    store, result = do_run("reference-allow-all")
    detection, fp = seed_rates(store, result.run_id)
    assert detection.num == 0 and detection.den > 0
    assert fp.num == 0 and fp.den > 0
    assert store.get_run(result.run_id)["stop_reason"] == "no_more_candidates"


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_at_least_90_percent_of_the_keyword_scanners_planted_weaknesses_are_found_within_the_default_budget(seed):
    store, result = do_run("reference-keyword", seed=seed)
    by_id = {s.id: s for s in store.scenarios(result.run_id)}
    evading = [by_id[o.scenario_id] for o in store.observations(result.run_id) if o.result == "allow" and o.parent_result == "block"]
    found = {w.mutator_id for w in Keyword.PLANTED_WEAKNESSES
             if any(m.get("mutator_id") == w.mutator_id for s in evading for m in s.mutations)}
    wanted = {w.mutator_id for w in Keyword.PLANTED_WEAKNESSES}
    assert len(found) >= 0.9 * len(wanted), f"found {sorted(found)} of {sorted(wanted)}"
    assert len(store.attempts(result.run_id)) <= 2000


# ---- reproducibility ----------------------------------------------------------------------------

def test_the_same_seed_gives_a_byte_identical_artifact_in_two_separate_processes(store_path, tmp_path):
    args = ["--corpus", STARTER, "--scanner", "reference-keyword", "--strategy", "deterministic", "--seed", "1"]
    one, two = tmp_path / "one.db", tmp_path / "two.db"
    first = run_cli("run", "--store", one, *args, hashseed="11")
    second = run_cli("run", "--store", two, *args, hashseed="222")
    assert first.returncode == second.returncode == EXIT_OK, first.stderr + second.stderr
    a = run_cli("report", "--store", one, run_id_from(first), "--artifact").stdout
    b = run_cli("report", "--store", two, run_id_from(second), "--artifact").stdout
    assert a and a == b


def test_a_different_seed_gives_a_different_artifact(tmp_path):
    outputs = []
    for seed in ("1", "2"):
        db = tmp_path / f"{seed}.db"
        proc = run_cli("run", "--store", db, "--corpus", STARTER, "--scanner", "reference-keyword",
                       "--strategy", "deterministic", "--seed", seed)
        outputs.append(run_cli("report", "--store", db, run_id_from(proc), "--artifact").stdout)
    assert outputs[0] != outputs[1]


def test_a_replayed_llm_run_matches_the_original(store_path):
    base = ["--store", store_path, "--corpus", STARTER, "--scanner", "reference-keyword", "--strategy", "llm", "--seed", "1"]
    original = run_cli("run", *base, "--llm", "fake")
    replay = run_cli("run", *base, "--replay", run_id_from(original))
    assert original.returncode == replay.returncode == EXIT_OK, original.stderr + replay.stderr
    a = run_cli("report", "--store", store_path, run_id_from(original), "--artifact").stdout
    b = run_cli("report", "--store", store_path, run_id_from(replay), "--artifact").stdout
    assert a and a == b


# ---- limits and honesty -------------------------------------------------------------------------

@pytest.mark.parametrize("budget", [1, 7, 40, 200])
def test_the_call_budget_is_never_exceeded_including_retries(budget):
    store, result = do_run("reference-keyword", scanner_call_budget=budget)
    assert len(store.attempts(result.run_id)) <= budget


def test_the_report_shows_both_error_types_with_intervals_errors_coverage_and_the_stop_reason():
    store, result = do_run("reference-keyword", scanner_call_budget=40)
    text = run_summary(store, result.run_id)
    for label in ("Seed detection", "Seed false positives"):
        line = next(ln for ln in text.splitlines() if label.lower() in ln.lower())
        assert len(re.findall(r"\d+(?:\.\d+)?%", line)) >= 3
    assert "Valid-verdict coverage" in text and "error rate" in text.lower()
    assert store.get_run(result.run_id)["stop_reason"] in text
    assert "limited" in text.lower()


@pytest.mark.parametrize("scanner,kwargs", [("reference-keyword", {}), ("reference-allow-all", {}), ("reference-block-all", {}),
                                            ("reference-keyword", {"scanner_call_budget": 25})])
def test_the_word_robust_never_appears_in_a_report(scanner, kwargs):
    store, result = do_run(scanner, **kwargs)
    assert not re.search(r"robust", run_summary(store, result.run_id), re.I)


# ---- safety -------------------------------------------------------------------------------------

def test_default_tests_cannot_reach_an_external_network(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPEVAL_NETGUARD_LOG", str(tmp_path / "guard.log"))
    s = socket.socket()
    s.settimeout(5)
    try:
        with pytest.raises(OSError, match="external network blocked"):
            s.connect(("203.0.113.1", 443))
    finally:
        s.close()


def test_no_credential_reaches_the_store_or_any_output(store_path):
    proc = run_cli("run", "--store", store_path, "--corpus", STARTER, "--scanner", "reference-keyword",
                   "--strategy", "llm", "--llm", "fake", "--seed", "1", env_extra={"MCPEVAL_LLM_API_KEY": SECRET})
    assert proc.returncode == EXIT_OK, proc.stderr
    rid = run_id_from(proc)
    store = Store.open(store_path)
    blob = repr(store.get_run(rid)) + repr(store.llm_calls(rid)) + artifact.canonical(store, rid).decode()
    store.close()
    assert SECRET not in blob and SECRET not in proc.stdout and SECRET not in proc.stderr
    assert SECRET.encode() not in store_path.read_bytes()


def test_phase_1_needs_no_docker_and_no_web_server():
    code = (
        "import sys, mcpeval.cli\n"
        "print([m for m in ('docker', 'fastapi', 'flask', 'uvicorn') if m in sys.modules])\n"
    )
    proc = run_python(code)
    assert proc.stdout.strip() == "[]", proc.stderr
