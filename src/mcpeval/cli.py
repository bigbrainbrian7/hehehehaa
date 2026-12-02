"""Command line: list-scanners, run and report."""

from __future__ import annotations

import argparse
import signal
import sqlite3
import sys
import threading
from pathlib import Path
from types import FrameType
from typing import Any

from mcpeval import adapters
from mcpeval.orchestrator import ActiveRunError, LLMUnavailableError, RunRequest, ValidationFailure, run
from mcpeval.store import SchemaVersionError, Store, StoreError

EXIT_OK, EXIT_ERROR, EXIT_VALIDATION, EXIT_ACTIVE_RUN, EXIT_LLM_UNAVAILABLE = 0, 1, 2, 4, 5


class _UsageError(Exception):
    pass


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:
        raise _UsageError(message)


def _non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise ValueError(text)
    return value


def _positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise ValueError(text)
    return value


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="mcpeval", description="Evaluate MCP scanners against an attack and benign corpus.")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    sub.add_parser("list-scanners", help="list registered scanners")

    run_p = sub.add_parser("run", help="run an evaluation")
    run_p.add_argument("--store", required=True, type=Path)
    run_p.add_argument("--corpus", required=True, type=Path)
    run_p.add_argument("--scanner", required=True)
    run_p.add_argument("--strategy", required=True, choices=["deterministic", "llm", "both"])
    run_p.add_argument("--seed", required=True, type=_non_negative_int)
    run_p.add_argument("--budget", type=_positive_int, default=2000, help="scanner call budget")
    run_p.add_argument("--runtime", help="container runtime (docker or podman) for a sandboxed run")
    run_p.add_argument("--image", help="pinned runner image for a sandboxed run")
    run_p.add_argument("--llm", choices=["fake", "live"], help="LLM client for the llm strategy")
    run_p.add_argument("--replay", metavar="RUN_ID", help="replay the LLM calls recorded by an earlier run")
    run_p.add_argument("--llm-model", help="model for --llm live (default: deepseek-flash)")
    run_p.add_argument(
        "--llm-base-url", help="OpenAI-compatible endpoint for --llm live (default: https://api.deepseek.com)"
    )

    report_p = sub.add_parser("report", help="print a run summary")
    report_p.add_argument("--store", required=True, type=Path)
    report_p.add_argument("run_id")
    report_p.add_argument("--artifact", action="store_true", help="print the canonical artifact instead")
    return parser


def _list_scanners() -> int:
    for info in adapters.list_scanners():
        print(f"{info['id']}\t{info['kind']}\t{info.get('version', '')}")
    return EXIT_OK


def _llm_client(args: argparse.Namespace) -> Any:
    from mcpeval import llm

    if args.llm == "fake":
        return llm.builtin_fake_client()
    if args.llm == "live":
        model = args.llm_model or llm.DEFAULT_LIVE_MODEL
        try:
            transport = llm.openai_chat_transport(args.llm_base_url or llm.DEFAULT_LIVE_BASE_URL, model)
            return llm.LiveLLMClient(model=model, transport=transport)
        except llm.LLMConfigError as exc:
            raise LLMUnavailableError(str(exc)) from None
    return None


def _run(args: argparse.Namespace) -> int:
    strategies = ["deterministic", "llm"] if args.strategy == "both" else [args.strategy]
    if "llm" in strategies and args.llm is None and args.replay is None:
        raise LLMUnavailableError("the llm strategy needs --llm or --replay")
    # Built once, before any run starts, so a bad live configuration is refused with no run row.
    llm_client = _llm_client(args) if "llm" in strategies and args.replay is None else None
    cancel = threading.Event()

    def stop(signum: int, frame: FrameType | None) -> None:
        cancel.set()

    signal.signal(signal.SIGINT, stop)
    store = Store.open(args.store)
    exit_code = EXIT_OK
    try:
        for strategy in strategies:
            request = RunRequest(
                scanner_id=args.scanner,
                corpus_path=args.corpus,
                strategy=strategy,
                seed=args.seed,
                scanner_call_budget=args.budget,
                runtime=args.runtime,
                image=args.image,
            )
            result = run(
                request,
                store,
                cancel=cancel,
                llm_client=llm_client if strategy == "llm" else None,
                replay_of=args.replay if strategy == "llm" else None,
                lock_path=f"{args.store}.lock",
            )
            print(f"strategy={strategy} run_id={result.run_id}")
            print(f"status={result.status} stop_reason={result.stop_reason}")
            if result.status == "errored":
                detail = store.get_run(result.run_id).get("error_detail")
                print(f"error: run ended with an error: {detail}", file=sys.stderr)
                exit_code = EXIT_ERROR
        return exit_code
    finally:
        store.close()


def _report(args: argparse.Namespace) -> int:
    from mcpeval import artifact, reports

    if not args.store.is_file():
        print(f"error: no store at {args.store}", file=sys.stderr)
        return EXIT_VALIDATION
    store = Store.open(args.store)
    try:
        if not store.has_run(args.run_id):
            print(f"error: no run {args.run_id!r} in {args.store}", file=sys.stderr)
            return EXIT_VALIDATION
        if args.artifact:
            sys.stdout.write(artifact.canonical(store, args.run_id).decode("utf-8"))
        else:
            print(reports.run_summary(store, args.run_id))
        return EXIT_OK
    finally:
        store.close()


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except _UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_VALIDATION
    try:
        if args.command == "list-scanners":
            return _list_scanners()
        if args.command == "run":
            return _run(args)
        return _report(args)
    except ValidationFailure as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_VALIDATION
    except ActiveRunError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ACTIVE_RUN
    except LLMUnavailableError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_LLM_UNAVAILABLE
    except (StoreError, SchemaVersionError, sqlite3.DatabaseError) as exc:
        print(f"error: store problem: {exc}", file=sys.stderr)
        return EXIT_ERROR
