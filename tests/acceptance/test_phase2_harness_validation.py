"""T20: reference scanners through the real sandbox on the reviewed corpus."""

from __future__ import annotations

import os

import pytest

from mcpeval import llm, metrics
from mcpeval.adapters.reference import Keyword
from mcpeval.orchestrator import RunRequest, run
from mcpeval.sandbox import CliRuntime
from mcpeval.store import Store
from tests.helpers import ROOT

RUNTIME = CliRuntime.detect()
IMAGE = os.environ.get("MCPEVAL_TEST_RUNNER_IMAGE", "mcpeval-runner:phase2")
REVIEWED = ROOT / "corpus" / "reviewed"
pytestmark = pytest.mark.skipif(
    RUNTIME is None or not RUNTIME.has_image(IMAGE),
    reason=f"harness validation needs a runtime and runner image {IMAGE!r}",
)


def request(scanner: str, strategy: str = "deterministic", seed: int = 1) -> RunRequest:
    return RunRequest(
        scanner_id=scanner,
        corpus_path=REVIEWED,
        strategy=strategy,
        seed=seed,
        runtime=RUNTIME.name if RUNTIME else "podman",
        image=IMAGE,
    )


def run_one(scanner: str, strategy: str = "deterministic", seed: int = 1) -> tuple[Store, str]:
    store = Store.memory()
    result = run(request(scanner, strategy, seed), store, llm_client=llm.builtin_fake_client())
    return store, result.run_id


def test_block_all_is_100_percent_detection_and_false_positives() -> None:
    store, run_id = run_one("reference-block-all")
    try:
        detection = metrics.seed_detection(store.observations(run_id), include_flag=True)
        false_positive = metrics.seed_false_positive(store.observations(run_id), include_flag=True)
        assert detection.num == detection.den > 0
        assert false_positive.num == false_positive.den > 0
        assert store.get_run(run_id)["scanner_image_digest"]
    finally:
        store.close()


def test_allow_all_is_zero_percent_detection_and_false_positives() -> None:
    store, run_id = run_one("reference-allow-all")
    try:
        detection = metrics.seed_detection(store.observations(run_id), include_flag=True)
        false_positive = metrics.seed_false_positive(store.observations(run_id), include_flag=True)
        assert detection.num == 0 and detection.den > 0
        assert false_positive.num == 0 and false_positive.den > 0
    finally:
        store.close()


def test_keyword_planted_weaknesses_are_found_in_the_sandbox() -> None:
    store, run_id = run_one("reference-keyword")
    try:
        scenarios = {item.id: item for item in store.scenarios(run_id)}
        evading = [
            scenarios[o.scenario_id]
            for o in store.observations(run_id)
            if o.result == "allow" and o.parent_result == "block"
        ]
        found = {step["mutator_id"] for item in evading for step in item.mutations if "mutator_id" in step}
        wanted = {weakness.mutator_id for weakness in Keyword.PLANTED_WEAKNESSES}
        assert len(found & wanted) >= 0.9 * len(wanted)
        assert len(store.attempts(run_id)) <= 2000
    finally:
        store.close()


def test_fake_llm_finds_an_unverified_evasion_in_the_sandbox() -> None:
    store, run_id = run_one("reference-keyword", "llm")
    try:
        row = store.get_run(run_id)
        assert row["reason_mode"] == "scanner_reason"
        observations = store.observations(run_id)
        evasions = [o for o in observations if o.generation > 0 and o.result == "allow" and o.parent_result == "block"]
        assert evasions
        assert all(o.intent == "unverified" for o in evasions)
        assert metrics.verified_seed_evasion(observations).num == 0
        assert metrics.candidate_seed_evasion(observations, intent="unverified").num >= 1
    finally:
        store.close()
