"""Scanner clients: they turn one scan request into one or two physical attempts."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from mcpeval.model import Scenario, Verdict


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
