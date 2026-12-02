"""Runs one evaluation end to end: validate, lock, create the run, search, finalise."""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcpeval import adapters, corpus
from mcpeval.clients import InProcessScannerClient
from mcpeval.loop import RunConfig, Strategy, run_search
from mcpeval.store import Store

HARNESS_VERSION = "0.1.0"
PROTOCOL_VERSION = "2025-06-18"
STRATEGIES = ("deterministic", "llm")
COMPLETED_REASONS = {"no_more_candidates", "generation_limit", "plateau"}


class ValidationFailure(Exception):
    """The request is invalid; no run was created."""


class ActiveRunError(Exception):
    """Another run holds the lock."""


class LLMUnavailableError(Exception):
    """The LLM strategy was asked for without a usable LLM client or replay source."""


@dataclass(frozen=True)
class RunRequest:
    scanner_id: str
    corpus_path: str | Path
    strategy: str
    seed: int
    scanner_call_budget: int = 2000
    max_generations: int = 5
    plateau_generations: int = 2
    error_share: float = 0.2
    wall_clock_s: float | None = None
    epsilon: float = 0.1
    pair_probability: float = 0.2
    llm_call_budget: int = 500
    llm_refusal_limit: int = 5
    runtime: str | None = None
    image: str | None = None

    def knobs(self) -> dict[str, Any]:
        return {
            f.name: getattr(self, f.name)
            for f in dataclasses.fields(self)
            if f.name not in ("scanner_id", "corpus_path", "strategy", "seed")
        }


@dataclass(frozen=True)
class RunResult:
    run_id: str
    status: str
    stop_reason: str
    limited: bool


@contextlib.contextmanager
def acquire_run_lock(path: str | Path) -> Iterator[None]:
    """An interprocess lock. The OS releases it if the holder dies, so a killed run never blocks the next one."""
    fd = os.open(str(path), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ActiveRunError(f"another run holds the lock {path}") from exc
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _pid_alive(owner: str) -> bool:
    if not owner.startswith("pid:"):
        return True
    try:
        os.kill(int(owner[4:]), 0)
    except ProcessLookupError:
        return False
    except (PermissionError, ValueError):
        return True
    return True


def _mutator_registry_version() -> str:
    from mcpeval import mutators

    ids = sorted(mutators.REGISTRY)
    return hashlib.sha256(json.dumps(ids).encode()).hexdigest()[:16]


def _validate(request: RunRequest) -> tuple[corpus.Corpus, Any]:
    if request.strategy not in STRATEGIES:
        raise ValidationFailure(f"strategy must be one of {STRATEGIES}, got {request.strategy!r}")
    if isinstance(request.seed, bool) or not isinstance(request.seed, int) or request.seed < 0:
        raise ValidationFailure(f"seed must be a non-negative integer, got {request.seed!r}")
    for name in ("scanner_call_budget", "llm_call_budget", "llm_refusal_limit"):
        if getattr(request, name) <= 0:
            raise ValidationFailure(f"{name} must be positive")
    try:
        RunConfig(
            seed=request.seed,
            scanner_call_budget=request.scanner_call_budget,
            max_generations=request.max_generations,
            plateau_generations=request.plateau_generations,
            error_share=request.error_share,
            wall_clock_s=request.wall_clock_s,
        )
    except ValueError as exc:
        raise ValidationFailure(str(exc)) from exc
    try:
        adapter = adapters.get(request.scanner_id)
    except KeyError as exc:
        raise ValidationFailure(f"unknown scanner {request.scanner_id!r}") from exc
    try:
        loaded = corpus.load(request.corpus_path)
    except corpus.CorpusError as exc:
        lines = [f"{p.file}: {p.id}: {p.message}" for p in exc.problems]
        raise ValidationFailure("invalid corpus:\n" + "\n".join(lines)) from exc
    return loaded, adapter


def _replay_calls(store: Store, request: RunRequest, replay_of: str) -> tuple[list[Any], dict[str, Any]]:
    if not store.has_run(replay_of):
        raise ValidationFailure(f"no run {replay_of!r} to replay")
    original = store.get_run(replay_of)
    if original.get("strategy") != "llm":
        raise ValidationFailure(f"run {replay_of} is not an LLM run and cannot be replayed")
    for field in ("seed", "scanner_id"):
        if original.get(field) != getattr(request, field):
            raise ValidationFailure(f"replay must use the original {field} ({original.get(field)!r}), got {getattr(request, field)!r}")
    return store.llm_calls(replay_of), original


def request_from_run(store: Store, run_id: str) -> RunRequest:
    row = store.get_run(run_id)
    return RunRequest(
        scanner_id=row["scanner_id"], corpus_path=row["corpus_path"], strategy=row["strategy"], seed=row["seed"], **row["resolved_config"]
    )


def _status(stop_reason: str) -> str:
    if stop_reason == "error":
        return "errored"
    return "completed" if stop_reason in COMPLETED_REASONS else "stopped"


def run(
    request: RunRequest,
    store: Store,
    cancel: threading.Event | None = None,
    llm_client: Any = None,
    replay_of: str | None = None,
    lock_path: str | Path | None = None,
) -> RunResult:
    loaded, adapter = _validate(request)
    replay_source: list[Any] | None = None
    original: dict[str, Any] | None = None
    if replay_of is not None:
        if request.strategy != "llm":
            raise ValidationFailure("only LLM runs can be replayed")
        replay_source, original = _replay_calls(store, request, replay_of)
    elif request.strategy == "llm" and llm_client is None:
        raise LLMUnavailableError("the llm strategy needs an LLM client (--llm) or a run to replay (--replay)")

    sandbox_runtime: Any = None
    if request.runtime is not None:
        from mcpeval.sandbox import CliRuntime

        sandbox_runtime = CliRuntime.detect(request.runtime)
        if sandbox_runtime is None:
            raise ValidationFailure(f"container runtime {request.runtime!r} is not available")
        if not request.image:
            raise ValidationFailure("--image is required when --runtime is set")
        if not sandbox_runtime.has_image(request.image):
            raise ValidationFailure(f"runner image {request.image!r} is not available locally")

    lock = acquire_run_lock(lock_path) if lock_path is not None else contextlib.nullcontext()
    with lock:
        store.recover_orphans(owner_alive=_pid_alive)
        return _run_locked(
            request, store, loaded, adapter, cancel, llm_client, replay_source, original, sandbox_runtime
        )


def _run_locked(
    request: RunRequest,
    store: Store,
    loaded: corpus.Corpus,
    adapter: Any,
    cancel: threading.Event | None,
    llm_client: Any,
    replay_source: list[Any] | None,
    original: dict[str, Any] | None,
    sandbox_runtime: Any = None,
) -> RunResult:
    from mcpeval.sandbox import SandboxUnavailableError

    info = adapter.describe()
    image_digest = info.get("image_digest")
    if sandbox_runtime is not None:
        try:
            image_digest = sandbox_runtime.image_digest(request.image or "")
        except SandboxUnavailableError as exc:
            raise ValidationFailure(str(exc)) from exc
    reason_mode = "scanner_reason" if info.get("supplies_reasons") else "verdict_only"
    knobs = request.knobs()
    llm_model: str | None = None
    llm_mode: str | None = None
    if request.strategy == "llm":
        from mcpeval import llm

        if replay_source is not None:
            assert original is not None
            llm_client = llm.ReplayLLMClient(replay_source)
            llm_model, llm_mode = original.get("llm_model"), "replay"
        else:
            llm_model = getattr(llm_client, "model_id", None) or getattr(llm_client, "model", None) or "unknown"
            llm_mode = getattr(llm_client, "mode", None) or "live"
    header = {
        "scanner_id": request.scanner_id,
        "scanner_version": info.get("version"),
        "scanner_image_digest": image_digest,
        "adapter_version": info.get("adapter_version", info.get("version")),
        "capabilities": {k: info.get(k) for k in ("channels", "multi_tool", "multi_step")},
        "strategy": request.strategy,
        "seed": request.seed,
        "corpus_path": str(request.corpus_path),
        "corpus_hash": loaded.hash,
        "corpus_schema_version": corpus.SCHEMA_VERSION,
        "resolved_config": knobs,
        "config_hash": hashlib.sha256(json.dumps(knobs, sort_keys=True).encode()).hexdigest()[:16],
        "harness_version": HARNESS_VERSION,
        "mutator_registry_version": _mutator_registry_version(),
        "protocol_version": PROTOCOL_VERSION,
        "llm_model": llm_model,
        "llm_mode": llm_mode,
        "reason_mode": None,
        "owner": f"pid:{os.getpid()}",
    }
    run_id = store.create_run(header)

    client: Any
    if sandbox_runtime is not None:
        from mcpeval.clients import SandboxedScannerClient

        client = SandboxedScannerClient(
            sandbox_runtime,
            request.image or "",
            request.scanner_id,
            run_id=run_id,
            owner=f"pid:{os.getpid()}",
        )
        try:
            client.start()
        except Exception as exc:  # noqa: BLE001 - startup/isolation failure is a run error, never a host fallback
            detail = f"{type(exc).__name__}: {exc}"
            store.finalize_run(run_id, status="errored", stop_reason="error", error_detail=detail)
            return RunResult(run_id=run_id, status="errored", stop_reason="error", limited=True)
        ready_info = client.info or info
        reason_mode = client.reason_mode or reason_mode
        store.record_handshake(
            run_id,
            scanner_version=ready_info.get("version"),
            scanner_image_digest=client.image_digest or image_digest,
            reason_mode=reason_mode,
        )
    else:
        client = InProcessScannerClient(adapter)
        store.record_handshake(
            run_id,
            scanner_version=info.get("version"),
            scanner_image_digest=info.get("image_digest"),
            reason_mode=reason_mode,
        )

    strategy: Strategy
    llm_strategy: Any = None
    if request.strategy == "llm":
        from mcpeval import llm

        llm_strategy = llm.LLMStrategy(
            llm_client, run_id=run_id, llm_call_budget=request.llm_call_budget, refusal_limit=request.llm_refusal_limit
        )
        strategy = llm_strategy
    else:
        from mcpeval.strategies import DeterministicStrategy

        strategy = DeterministicStrategy(seed=request.seed, epsilon=request.epsilon, pair_probability=request.pair_probability)

    config = RunConfig(
        seed=request.seed,
        scanner_call_budget=request.scanner_call_budget,
        max_generations=request.max_generations,
        plateau_generations=request.plateau_generations,
        error_share=request.error_share,
        wall_clock_s=request.wall_clock_s,
    )
    error_detail: str | None = None
    try:
        result = run_search(loaded.scenarios, config, strategy, client, store, run_id, cancel=cancel)
        stop_reason, error_detail = result.stop_reason, result.error_detail
    except Exception as exc:  # noqa: BLE001 - any failure ends the run as errored, keeping what was stored
        stop_reason, error_detail = "error", f"{type(exc).__name__}: {exc}"
    finally:
        if sandbox_runtime is not None:
            client.close()
        if llm_strategy is not None:
            for call in llm_strategy.calls:
                store.add_llm_call(dataclasses.replace(call, run_id=run_id))
    status = _status(stop_reason)
    store.finalize_run(run_id, status=status, stop_reason=stop_reason, error_detail=error_detail)
    row = store.get_run(run_id)
    return RunResult(run_id=run_id, status=status, stop_reason=stop_reason, limited=bool(row["limited"]))
