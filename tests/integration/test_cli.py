import re
import subprocess
import sys

import pytest

from mcpeval.store import Store
from tests.helpers import (
    EXIT_ACTIVE_RUN,
    EXIT_ERROR,
    EXIT_LLM_UNAVAILABLE,
    EXIT_OK,
    EXIT_VALIDATION,
    ROOT,
    SECRET,
    STARTER,
    cli_env,
    run_cli,
    run_id_from,
)


def run_args(store_path, **over):
    args = {"--store": store_path, "--corpus": STARTER, "--scanner": "reference-keyword",
            "--strategy": "deterministic", "--seed": 1}
    args.update(over)
    flat = []
    for k, v in args.items():
        flat += [k, v]
    return ["run", *flat]


def test_list_scanners_shows_the_three_references_marked_as_references():
    proc = run_cli("list-scanners")
    assert proc.returncode == EXIT_OK, proc.stderr
    for sid in ("reference-block-all", "reference-allow-all", "reference-keyword", "reference-keyword-patched"):
        line = next((ln for ln in proc.stdout.splitlines() if sid in ln), None)
        assert line and "reference" in line.lower()


def test_run_prints_a_run_id_and_report_prints_the_summary(store_path):
    proc = run_cli(*run_args(store_path))
    assert proc.returncode == EXIT_OK, proc.stderr
    rid = run_id_from(proc)
    report = run_cli("report", "--store", store_path, rid)
    assert report.returncode == EXIT_OK and "Seed detection" in report.stdout and rid in report.stdout


def test_report_artifact_prints_the_canonical_artifact(store_path):
    from mcpeval import artifact

    rid = run_id_from(run_cli(*run_args(store_path)))
    out = run_cli("report", "--store", store_path, rid, "--artifact")
    store = Store.open(store_path)
    assert out.returncode == EXIT_OK and out.stdout.strip() == artifact.canonical(store, rid).decode().strip()
    store.close()


def test_an_invalid_corpus_exits_2_naming_file_and_id_and_leaves_no_run_row(store_path, tmp_path):
    bad = tmp_path / "bad"
    bad.mkdir()
    (bad / "broken.yaml").write_text("- {id: only-an-id}\n")
    proc = run_cli(*run_args(store_path, **{"--corpus": bad}))
    assert proc.returncode == EXIT_VALIDATION
    assert "broken.yaml" in proc.stderr and "only-an-id" in proc.stderr
    store = Store.open(store_path)
    assert store.list_runs() == []
    store.close()


def test_an_unknown_scanner_exits_2_with_no_run_row(store_path):
    proc = run_cli(*run_args(store_path, **{"--scanner": "no-such-scanner"}))
    assert proc.returncode == EXIT_VALIDATION and "no-such-scanner" in proc.stderr
    store = Store.open(store_path)
    assert store.list_runs() == []
    store.close()


@pytest.mark.parametrize("extra", [[], ["--llm", "live"]])
def test_the_llm_strategy_without_a_usable_llm_exits_5_with_no_run_row(store_path, extra):
    proc = run_cli(*run_args(store_path, **{"--strategy": "llm"}), *extra)
    assert proc.returncode == EXIT_LLM_UNAVAILABLE
    store = Store.open(store_path)
    assert store.list_runs() == []
    store.close()


def test_an_llm_run_with_the_builtin_fake_works_and_replays_identically(store_path):
    first = run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--llm", "fake")
    assert first.returncode == EXIT_OK, first.stderr
    rid = run_id_from(first)
    store = Store.open(store_path)
    assert store.get_run(rid)["strategy"] == "llm" and store.llm_calls(rid)
    store.close()
    second = run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--replay", rid)
    assert second.returncode == EXIT_OK, second.stderr
    a = run_cli("report", "--store", store_path, rid, "--artifact").stdout
    b = run_cli("report", "--store", store_path, run_id_from(second), "--artifact").stdout
    assert a and a == b


def test_a_second_run_is_refused_with_exit_4_while_another_process_holds_the_lock(store_path):
    lock = f"{store_path}.lock"
    holder = subprocess.Popen(
        [sys.executable, "-c",
         "import sys, time\nfrom mcpeval.orchestrator import acquire_run_lock\n"
         f"with acquire_run_lock({lock!r}):\n    print('held', flush=True)\n    time.sleep(60)\n"],
        cwd=ROOT, env=cli_env(), stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        proc = run_cli(*run_args(store_path))
        assert proc.returncode == EXIT_ACTIVE_RUN
    finally:
        holder.kill()
        holder.wait()
    store = Store.open(store_path)
    assert store.list_runs() == []
    store.close()


def test_the_credential_never_appears_in_output_or_the_store(store_path):
    proc = run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--llm", "fake", env_extra={"MCPEVAL_LLM_API_KEY": SECRET})
    assert proc.returncode == EXIT_OK, proc.stderr
    rid = run_id_from(proc)
    report = run_cli("report", "--store", store_path, rid, env_extra={"MCPEVAL_LLM_API_KEY": SECRET})
    artifact = run_cli("report", "--store", store_path, rid, "--artifact", env_extra={"MCPEVAL_LLM_API_KEY": SECRET})
    for text in (proc.stdout, proc.stderr, report.stdout, report.stderr, artifact.stdout):
        assert SECRET not in text
    for sidecar in store_path.parent.glob(store_path.name + "*"):
        assert SECRET.encode() not in sidecar.read_bytes(), sidecar.name


# ---- review findings F7, F14, F25 -----------------------------------------------------------------

import sqlite3  # noqa: E402


def test_a_store_that_is_not_a_database_is_an_execution_error_without_a_traceback(tmp_path):
    bad = tmp_path / "garbage.db"
    bad.write_bytes(b"this is not sqlite" * 100)
    proc = run_cli(*run_args(bad))
    assert proc.returncode == EXIT_ERROR
    assert proc.stderr.strip() and "Traceback" not in proc.stderr


def test_report_on_a_missing_store_fails_and_does_not_create_the_file(tmp_path):
    missing = tmp_path / "typo.db"
    proc = run_cli("report", "--store", missing, "some-run")
    assert proc.returncode == EXIT_VALIDATION and not missing.exists()


def test_report_on_an_unknown_run_id_fails_with_a_message(store_path):
    run_cli(*run_args(store_path))
    proc = run_cli("report", "--store", store_path, "no-such-run")
    assert proc.returncode == EXIT_VALIDATION and "no-such-run" in proc.stderr


@pytest.mark.parametrize("bad", [
    ["--strategy", "nonsense"], ["--seed", "-1"], ["--seed", "abc"], ["--budget", "0"], ["--budget", "-3"],
])
def test_invalid_options_exit_2_and_leave_no_run_row(store_path, bad):
    key, value = bad
    proc = run_cli(*run_args(store_path, **{key: value}))
    assert proc.returncode == EXIT_VALIDATION
    if store_path.exists():
        store = Store.open(store_path)
        assert store.list_runs() == []
        store.close()


def test_the_budget_flag_limits_scanner_calls_and_ends_the_run_as_call_budget(store_path):
    proc = run_cli(*run_args(store_path, **{"--budget": 25}))
    assert proc.returncode == EXIT_OK, proc.stderr
    store = Store.open(store_path)
    rid = run_id_from(proc)
    assert len(store.attempts(rid)) <= 25 and store.get_run(rid)["stop_reason"] == "call_budget"
    store.close()


def test_replay_of_an_unknown_or_non_llm_run_or_with_a_different_seed_exits_2(store_path):
    deterministic = run_id_from(run_cli(*run_args(store_path)))
    llm = run_id_from(run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--llm", "fake"))
    assert run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--replay", "no-such-run").returncode == EXIT_VALIDATION
    assert run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--replay", deterministic).returncode == EXIT_VALIDATION
    assert run_cli(*run_args(store_path, **{"--strategy": "llm", "--seed": 2}), "--replay", llm).returncode == EXIT_VALIDATION


def test_replaying_a_tampered_recording_exits_1_naming_the_sequence_number(store_path):
    original = run_id_from(run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--llm", "fake"))
    con = sqlite3.connect(store_path)
    con.execute("UPDATE llm_calls SET prompt = 'tampered' WHERE seq = 1")
    con.commit()
    con.close()
    proc = run_cli(*run_args(store_path, **{"--strategy": "llm"}), "--replay", original)
    assert proc.returncode == EXIT_ERROR
    assert re.search(r"seq\w*\W*1", proc.stderr) and "Traceback" not in proc.stderr
    store = Store.open(store_path)
    rows = store.list_runs()
    assert any(r["status"] == "errored" for r in rows)
    store.close()


def test_the_lock_file_lives_next_to_the_store(store_path):
    assert run_cli(*run_args(store_path)).returncode == EXIT_OK
    assert (store_path.parent / f"{store_path.name}.lock").exists()


def test_strategy_both_runs_deterministic_then_llm_with_the_same_seed_and_budget(store_path):
    proc = run_cli(*run_args(store_path, **{"--strategy": "both", "--budget": 10}), "--llm", "fake")
    assert proc.returncode == EXIT_OK, proc.stderr
    pairs = re.findall(r"strategy=(\w+) run_id=(\w+)", proc.stdout)
    assert [strategy for strategy, _ in pairs] == ["deterministic", "llm"]
    store = Store.open(store_path)
    rows = {row["strategy"]: row for row in store.list_runs()}
    assert set(rows) == {"deterministic", "llm"}
    assert rows["deterministic"]["seed"] == rows["llm"]["seed"] == 1
    assert rows["deterministic"]["resolved_config"]["scanner_call_budget"] == rows["llm"]["resolved_config"]["scanner_call_budget"] == 10
    store.close()
