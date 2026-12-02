"""Scanner clients: they turn one scan request into one or two physical attempts."""

from __future__ import annotations

import os
import select
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from mcpeval.model import Scenario, Verdict
from mcpeval.protocol import FATAL_ERROR_KINDS, HostSession, ProtocolError, read_message, write_message


class FatalScannerError(Exception):
    """The scanner can no longer be used; the run must end."""


@dataclass(frozen=True)
class Attempt:
    attempt: int
    verdict: Verdict

    @property
    def result(self) -> str:
        return self.verdict.result

    @property
    def error_kind(self) -> str | None:
        return self.verdict.error_kind

    @property
    def error_detail(self) -> str | None:
        return self.verdict.error_detail


class Adapter(Protocol):
    def describe(self) -> dict[str, Any]: ...

    def scan(self, scenario: Scenario) -> Verdict: ...


def supports(info: dict[str, Any], scenario: Scenario) -> bool:
    """Whether a scanner with this description can be given the scenario at all."""
    if scenario.channel not in info.get("channels", ()):
        return False
    if len(scenario.tools) > 1 and not info.get("multi_tool", False):
        return False
    return not (scenario.steps and not info.get("multi_step", False))


def _as_verdict(value: str | Verdict) -> Verdict:
    if isinstance(value, Verdict):
        return value
    if value == "error":
        return Verdict.from_dict({"result": "error", "error_kind": "scanner_error", "error_detail": "scanner returned an error"})
    return Verdict.from_dict({"result": value, "reason": None if value == "allow" else f"rule returned {value}"})


class _RetryingClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, int, bool]] = []

    def _one(self, scenario: Scenario, attempt: int) -> Verdict:
        raise NotImplementedError

    def scan(self, scenario: Scenario, retry_allowed: bool) -> list[Attempt]:
        attempts: list[Attempt] = []
        for number in (1, 2):
            allowed = retry_allowed and number == 1
            self.calls.append((scenario.id, number, allowed))
            verdict = self._one(scenario, number)
            attempts.append(Attempt(number, verdict))
            if verdict.result != "error" or not allowed:
                break
        return attempts


class FakeScannerClient(_RetryingClient):
    """Test double driven by a rule function `rule(scenario, attempt) -> result`."""

    def __init__(self, rule: Callable[[Scenario, int], str | Verdict], supports: Callable[[Scenario], bool] | None = None) -> None:
        super().__init__()
        self._rule = rule
        self._supports = supports

    def supports(self, scenario: Scenario) -> bool:
        return True if self._supports is None else self._supports(scenario)

    def _one(self, scenario: Scenario, attempt: int) -> Verdict:
        return _as_verdict(self._rule(scenario, attempt))


class InProcessScannerClient(_RetryingClient):
    """Calls an adapter in this process. Adapter exceptions become error verdicts; FatalScannerError ends the run."""

    def __init__(self, adapter: Adapter) -> None:
        super().__init__()
        self.adapter = adapter
        self.info = adapter.describe()

    def supports(self, scenario: Scenario) -> bool:
        return supports(self.info, scenario)

    def _one(self, scenario: Scenario, attempt: int) -> Verdict:
        started = time.monotonic()
        try:
            verdict = self.adapter.scan(scenario)
        except FatalScannerError:
            raise
        except Exception as exc:  # noqa: BLE001 - any adapter failure is recorded as an error verdict
            detail = f"{type(exc).__name__}: {exc}" or type(exc).__name__
            return Verdict.from_dict({"result": "error", "error_kind": "adapter_exception", "error_detail": detail})
        if verdict.latency_ms is None:
            return Verdict.from_dict(
                {
                    "result": verdict.result,
                    "reason": verdict.reason,
                    "raw_output": verdict.raw_output,
                    "error_kind": verdict.error_kind,
                    "error_detail": verdict.error_detail,
                    "latency_ms": round((time.monotonic() - started) * 1000, 3),
                }
            )
        return verdict


class SandboxedScannerClient(_RetryingClient):
    """One scan request per attempt over the container runner's line protocol.

    Adapter exceptions and timeouts come back as retryable error verdicts. Protocol
    violations, host deadlines and runner exits are fatal and end the run.
    """

    def __init__(
        self,
        runtime: Any,
        image: str,
        scanner_id: str,
        *,
        run_id: str = "",
        owner: str | None = None,
        startup_timeout_s: float = 15.0,
        deadline_grace_s: float = 5.0,
    ) -> None:
        super().__init__()
        self.runtime = runtime
        self.image = image
        self.scanner_id = scanner_id
        self.run_id = run_id
        self.owner = owner
        self.startup_timeout_s = startup_timeout_s
        self.deadline_grace_s = deadline_grace_s
        self.info: dict[str, Any] | None = None
        self.image_digest: str | None = None
        self.reason_mode: str | None = None
        self._session: Any = None
        self._host: HostSession | None = None
        self._started = False
        self._closed = False
        self._counter = 0

    def start(self) -> None:
        if self._started or self._closed:
            raise RuntimeError("this sandbox client was already started or closed")
        from mcpeval.sandbox import SandboxConfig

        config = SandboxConfig(
            image=self.image,
            command=("python", "-m", "mcpeval.runner", "--adapter", self.scanner_id),
            run_id=self.run_id,
            owner=self.owner or f"pid:{os.getpid()}",
        )
        self._session = self.runtime.start(config)
        try:
            self._host = HostSession()
            write_message(self._session.stdin, self._host.hello(self.run_id))
            reply = self._await(self.startup_timeout_s)
            if reply["type"] == "error":
                raise FatalScannerError(f"{reply['error_kind']}: {reply['error_detail']}")
            if reply["type"] != "ready":
                raise FatalScannerError(f"runner sent {reply['type']!r} instead of ready")
            self.info = dict(reply["describe"])
            self.image_digest = str(reply.get("image_digest") or self._session.image_digest)
            self.info["image_digest"] = self.image_digest
            self.reason_mode = "scanner_reason" if self.info.get("supplies_reasons") else "verdict_only"
            self._started = True
        except BaseException:
            self.close()
            raise

    def supports(self, scenario: Scenario) -> bool:
        if self.info is None:
            raise RuntimeError("the sandbox client has not completed its ready handshake")
        return supports(self.info, scenario)

    def _await(self, timeout: float) -> dict[str, Any]:
        assert self._session is not None and self._host is not None
        stream = self._session.stdout
        ready, _, _ = select.select([stream], [], [], max(timeout, 0.0))
        if not ready:
            raise FatalScannerError(f"runner_timeout: no reply within {timeout:g}s")
        try:
            message = read_message(stream)
        except ProtocolError as exc:
            raise FatalScannerError(f"protocol_error: {exc.detail}") from exc
        if message is None:
            raise FatalScannerError("runner_exit: the runner closed its stdout")
        try:
            return self._host.accept(message)
        except ProtocolError as exc:
            raise FatalScannerError(f"protocol_error: {exc.detail}") from exc

    def _one(self, scenario: Scenario, attempt: int) -> Verdict:
        assert self._host is not None and self._session is not None and self.info is not None
        started = time.monotonic()
        self._counter += 1
        request_id = f"{scenario.id}:{attempt}:{self._counter}"
        message = self._host.scan(request_id, scenario.to_dict())
        try:
            write_message(self._session.stdin, message)
        except (BrokenPipeError, OSError) as exc:
            raise FatalScannerError(f"runner_exit: could not write to the runner ({type(exc).__name__})") from exc
        timeout = float(self.info.get("timeout_s", 5.0)) + self.deadline_grace_s
        reply = self._await(timeout)
        if reply["type"] == "error":
            kind, detail = str(reply["error_kind"]), str(reply["error_detail"])
            if kind in FATAL_ERROR_KINDS:
                raise FatalScannerError(f"{kind}: {detail}")
            return Verdict.from_dict({"result": "error", "error_kind": kind, "error_detail": detail})
        verdict = Verdict.from_dict(reply["verdict"])
        if verdict.latency_ms is None:
            return Verdict.from_dict(
                {
                    "result": verdict.result,
                    "reason": verdict.reason,
                    "raw_output": verdict.raw_output,
                    "error_kind": verdict.error_kind,
                    "error_detail": verdict.error_detail,
                    "latency_ms": round((time.monotonic() - started) * 1000, 3),
                }
            )
        return verdict

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._started and self._host is not None and self._session is not None:
            try:
                write_message(self._session.stdin, self._host.shutdown())
            except (ProtocolError, BrokenPipeError, OSError):
                pass
        if self._session is not None:
            self._session.close()
