import subprocess
import sys

import pytest

from mcpeval.store import Store
from tests.helpers import (
    EXIT_ACTIVE_RUN,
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
    for sid in ("reference-block-all", "reference-allow-all", "reference-keyword"):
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
    assert SECRET.encode() not in store_path.read_bytes()
