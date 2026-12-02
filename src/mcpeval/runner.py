"""In-container runner (T15): stdio protocol loop around one scanner adapter.

The runner is the only process that talks to the adapter. It validates the host
line protocol, invokes the adapter in its own process group so a timeout can
kill the whole scanner tree, and turns adapter failures into ``error`` verdicts.
Stdout carries protocol messages only; adapter output is discarded.
"""

from __future__ import annotations

import argparse
import multiprocessing
import os
import signal
import sys
import time
from collections.abc import Sequence
from multiprocessing.connection import Connection
from typing import Any, BinaryIO

from mcpeval.clients import Adapter
from mcpeval.model import MAX_REASON_CHARS, Scenario, ValidationError, Verdict
from mcpeval.protocol import (
    RETRYABLE_ERROR_KINDS,
    ProtocolError,
    RunnerSession,
    read_message,
    write_message,
)

RUNNER_VERSION = "1.0"
MAX_STDERR_BYTES = 64 * 1024
_DEFAULT_ADAPTER_TIMEOUT_S = 5.0
_EXIT_IO = 1
EXIT_PROTOCOL = 2


class _BoundedStderr:
    """Stderr sink that stops writing after a fixed budget."""

    def __init__(self, stream: BinaryIO | None) -> None:
        self._stream = stream
        self._written = 0

    def write(self, text: str) -> None:
        if self._stream is None:
            return
        data = text.encode("utf-8")
        room = MAX_STDERR_BYTES - self._written
        if room <= 0:
            return
        chunk = data[:room]
        try:
            self._stream.write(chunk)
            self._stream.flush()
        except (BrokenPipeError, OSError):
            return
        self._written += len(chunk)


def _log(stderr: _BoundedStderr, text: str) -> None:
    stderr.write(f"mcpeval.runner: {text}\n")


def _resolve_timeout(describe: dict[str, Any], override: float | None) -> float:
    raw = override if override is not None else describe.get("timeout_s", _DEFAULT_ADAPTER_TIMEOUT_S)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or raw <= 0:
        raise ProtocolError("adapter timeout_s must be a positive number")
    return float(raw)


def _silence_stdio() -> None:
    """Point the adapter process's stdio at the null device.

    fd 0 matters too: an adapter must not be able to consume the host protocol
    stream or otherwise read the runner's stdin.
    """
    try:
        devnull = os.open(os.devnull, os.O_RDWR)
    except OSError:
        return
    try:
        for fd in (0, 1, 2):
            os.dup2(devnull, fd)
    except OSError:
        pass
    finally:
        os.close(devnull)


def _verdict_payload(verdict: Verdict) -> dict[str, Any]:
    payload: dict[str, Any] = {"result": verdict.result}
    for key in ("reason", "raw_output", "error_kind", "error_detail", "latency_ms"):
        value = getattr(verdict, key)
        if value is not None:
            payload[key] = value
    return payload


def _error_payload(error_kind: str, detail: str) -> dict[str, Any]:
    message = detail.strip() or error_kind
    return _verdict_payload(
        Verdict.from_dict(
            {
                "result": "error",
                "error_kind": error_kind,
                "error_detail": message[:MAX_REASON_CHARS],
            }
        )
    )


def _scan_child(adapter: Adapter, scenario: Scenario, connection: Connection) -> None:
    """Run one adapter call in a new session/process group and send back its result."""
    try:
        os.setsid()
    except OSError:
        pass
    _silence_stdio()
    try:
        verdict = adapter.scan(scenario)
    except Exception as exc:  # noqa: BLE001 - every adapter failure becomes an error verdict
        payload: tuple[str, Any] = ("adapter_exception", f"{type(exc).__name__}: {exc}")
    else:
        if isinstance(verdict, Verdict):
            payload = ("verdict", _verdict_payload(verdict))
        else:
            payload = ("scanner_garbage", f"adapter returned {type(verdict).__name__}, not a Verdict")
    try:
        connection.send(payload)
    except (BrokenPipeError, EOFError, OSError):
        pass
    finally:
        connection.close()


def _kill_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _run_adapter(adapter: Adapter, scenario: Scenario, timeout_s: float) -> dict[str, Any]:
    """Invoke the adapter in a child process group and map the outcome to a verdict dict."""
    started = time.monotonic()
    context = multiprocessing.get_context("fork")
    parent_connection, child_connection = context.Pipe(duplex=False)
    process = context.Process(target=_scan_child, args=(adapter, scenario, child_connection), daemon=True)
    try:
        process.start()
    except Exception as exc:  # noqa: BLE001 - a failed spawn is an adapter-level fault
        parent_connection.close()
        child_connection.close()
        return _error_payload("adapter_exception", f"could not start the adapter process: {type(exc).__name__}: {exc}")
    child_connection.close()
    pid = process.pid
    assert pid is not None

    payload: tuple[str, Any] | None = None
    try:
        deadline = time.monotonic() + timeout_s
        while True:
            if parent_connection.poll(0):
                payload = parent_connection.recv()
                break
            if not process.is_alive():
                if parent_connection.poll(0.1):
                    payload = parent_connection.recv()
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            parent_connection.poll(min(remaining, 0.05))
        if payload is None and parent_connection.poll(0.1):
            payload = parent_connection.recv()
    finally:
        parent_connection.close()

    if payload is None and process.is_alive():
        _kill_group(pid)
        process.join(2)
        if process.is_alive():
            process.kill()
            process.join(2)
        return _error_payload("scanner_timeout", f"adapter exceeded {timeout_s:g}s")

    # The adapter may have left helper processes behind; the scan owns that tree.
    if process.is_alive():
        _kill_group(pid)
    process.join(2)
    if process.is_alive():
        process.kill()
        process.join(2)
    elapsed_ms = round((time.monotonic() - started) * 1000, 3)

    if payload is None:
        return _error_payload("scanner_garbage", "adapter process exited without returning a verdict")

    kind, data = payload
    if kind == "adapter_exception":
        return _error_payload("adapter_exception", str(data))
    if kind != "verdict":
        return _error_payload("scanner_garbage", str(data))
    try:
        verdict = Verdict.from_dict(data)
    except ValidationError as exc:
        return _error_payload("scanner_garbage", f"adapter returned an invalid verdict: {exc}")
    if verdict.result == "error" and verdict.error_kind not in RETRYABLE_ERROR_KINDS:
        return _error_payload("scanner_garbage", f"adapter returned an unknown error kind {verdict.error_kind!r}")
    result = _verdict_payload(verdict)
    result.setdefault("latency_ms", elapsed_ms)
    return result


def _send_fatal(session: RunnerSession, stdout: BinaryIO, error: ProtocolError) -> None:
    try:
        message = session.error("protocol_error", error.detail, seq=error.seq)
        write_message(stdout, message)
    except (ProtocolError, BrokenPipeError, OSError):
        pass


def serve(
    adapter: Adapter,
    stdin: BinaryIO,
    stdout: BinaryIO,
    stderr: BinaryIO | None = None,
    *,
    runner_version: str = RUNNER_VERSION,
    image_digest: str | None = None,
    timeout_s: float | None = None,
) -> int:
    """Run the stdio protocol loop until shutdown or stdin closes. Returns an exit code."""
    log = _BoundedStderr(stderr)
    session = RunnerSession()
    try:
        first = read_message(stdin)
        if first is None:
            return 0
        session.accept(first)
        describe = adapter.describe()
        if not isinstance(describe, dict):
            raise ProtocolError("adapter describe() must return a mapping")
        declared_version = describe.get("adapter_version", describe.get("version"))
        adapter_version = declared_version if isinstance(declared_version, str) and declared_version else "unknown"
        adapter_timeout = _resolve_timeout(describe, timeout_s)
        ready = session.ready(
            describe=describe,
            image_digest=image_digest or "unknown",
            runner_version=runner_version,
            adapter_version=adapter_version,
        )
        write_message(stdout, ready)
        _log(log, f"ready adapter={describe.get('id', 'unknown')} version={adapter_version}")
    except ProtocolError as exc:
        _log(log, f"fatal protocol error: {exc.detail}")
        _send_fatal(session, stdout, exc)
        return EXIT_PROTOCOL
    except (BrokenPipeError, OSError) as exc:
        _log(log, f"stdio failure: {type(exc).__name__}: {exc}")
        return _EXIT_IO

    while True:
        try:
            message = read_message(stdin)
            if message is None:
                return 0
            request = session.accept(message)
        except ProtocolError as exc:
            _log(log, f"fatal protocol error: {exc.detail}")
            _send_fatal(session, stdout, exc)
            return EXIT_PROTOCOL
        except (BrokenPipeError, OSError) as exc:
            _log(log, f"stdio failure: {type(exc).__name__}: {exc}")
            return _EXIT_IO

        if request["type"] == "shutdown":
            _log(log, "shutdown")
            return 0

        scenario = Scenario.from_dict(request["scenario"])
        verdict = _run_adapter(adapter, scenario, adapter_timeout)
        try:
            write_message(stdout, session.verdict(request, verdict))
        except ProtocolError as exc:
            _log(log, f"fatal protocol error: {exc.detail}")
            _send_fatal(session, stdout, exc)
            return EXIT_PROTOCOL
        except BrokenPipeError:
            return _EXIT_IO


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpeval.runner", description="Run one scanner adapter behind the mcpeval line protocol.")
    parser.add_argument("--adapter", required=True, help="registered scanner id to run")
    args = parser.parse_args(argv)
    from mcpeval import adapters

    try:
        adapter = adapters.get(args.adapter)
    except KeyError as exc:
        print(f"mcpeval.runner: {exc}", file=sys.stderr)
        return EXIT_PROTOCOL
    image_digest = os.environ.get("MCPEVAL_IMAGE_DIGEST", "unknown")
    return serve(
        adapter,
        sys.stdin.buffer,
        sys.stdout.buffer,
        sys.stderr.buffer,
        runner_version=RUNNER_VERSION,
        image_digest=image_digest,
    )


if __name__ == "__main__":
    raise SystemExit(main())
