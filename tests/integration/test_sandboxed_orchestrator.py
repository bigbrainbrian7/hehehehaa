"""Sandboxed client/orchestrator lifecycle. Skips without a runtime and runner image."""

from __future__ import annotations

import os
import subprocess
import threading

import pytest

from mcpeval.orchestrator import RunRequest, ValidationFailure, run
from mcpeval.sandbox import CliRuntime
from mcpeval.store import Store
from tests.helpers import STARTER, run_cli, run_id_from

RUNTIME = CliRuntime.detect()
IMAGE = os.environ.get("MCPEVAL_TEST_RUNNER_IMAGE", "mcpeval-runner:phase2")
RUNTIME_NAME = RUNTIME.name if RUNTIME is not None else "podman"
pytestmark = pytest.mark.skipif(
    RUNTIME is None or not RUNTIME.has_image(IMAGE),
    reason=f"sandbox test needs a runtime and runner image {IMAGE!r}",
)


def request(**over: object) -> RunRequest:
    base: dict[str, object] = {
        "scanner_id": "reference-keyword",
        "corpus_path": STARTER,
        "strategy": "deterministic",
        "seed": 1,
        "scanner_call_budget": 20,
        "runtime": RUNTIME_NAME,
        "image": IMAGE,
    }
    base.update(over)
    return RunRequest(
        scanner_id=str(base["scanner_id"]),
        corpus_path=base["corpus_path"],
        strategy=str(base["strategy"]),
        seed=int(base["seed"]),
        scanner_call_budget=int(base["scanner_call_budget"]),  # type: ignore[arg-type]
        runtime=base["runtime"],  # type: ignore[arg-type]
        image=base["image"],  # type: ignore[arg-type]
    )


def containers_for(run_id: str) -> list[str]:
    assert RUNTIME is not None
    proc = subprocess.run(
        [RUNTIME.executable, "ps", "-a", "--filter", f"label=mcpeval.run={run_id}", "--format", "{{.Names}}"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def test_sandboxed_run_records_provenance_and_leaves_no_container(tmp_path) -> None:
    store = Store.memory()
    try:
        result = run(request(), store, lock_path=tmp_path / "run.lock")
        row = store.get_run(result.run_id)
        assert result.status == "stopped" and result.stop_reason == "call_budget"
        assert row["scanner_version"] == "1.0"
        assert row["scanner_image_digest"]
        assert row["reason_mode"] == "scanner_reason"
        assert store.attempts(result.run_id)
        assert containers_for(result.run_id) == []
    finally:
        store.close()


def test_a_cancelled_sandboxed_run_stops_and_cleans_up(tmp_path) -> None:
    store = Store.memory()
    cancel = threading.Event()
    cancel.set()
    try:
        result = run(request(), store, cancel=cancel, lock_path=tmp_path / "run.lock")
        assert result.stop_reason == "user_stopped"
        assert containers_for(result.run_id) == []
    finally:
        store.close()


def test_unavailable_runtime_is_refused_before_a_run_row(tmp_path) -> None:
    store = Store.memory()
    try:
        with pytest.raises(ValidationFailure):
            run(request(runtime="no-such-runtime"), store, lock_path=tmp_path / "run.lock")
        assert store.list_runs() == []
    finally:
        store.close()


def test_sandboxed_artifact_is_identical_across_processes(tmp_path) -> None:
    args = [
        "--corpus", STARTER,
        "--scanner", "reference-keyword",
        "--strategy", "deterministic",
        "--seed", "1",
        "--budget", "20",
        "--runtime", RUNTIME_NAME,
        "--image", IMAGE,
    ]
    artifacts = []
    for hashseed in ("11", "222"):
        db = tmp_path / f"{hashseed}.db"
        proc = run_cli("run", "--store", db, *args, hashseed=hashseed)
        assert proc.returncode == 0, proc.stderr
        report = run_cli("report", "--store", db, run_id_from(proc), "--artifact", hashseed=hashseed)
        assert report.returncode == 0, report.stderr
        artifacts.append(report.stdout)
    assert artifacts[0] and artifacts[0] == artifacts[1]
