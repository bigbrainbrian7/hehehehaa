"""The adaptive search loop. It knows nothing about storage, mutators or LLMs beyond the interfaces it is given."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

from mcpeval.clients import Attempt, FatalScannerError
from mcpeval.model import Scenario, Verdict, is_limited


class StrategyContractError(Exception):
    """A strategy proposed children that break the strategy contract."""


@dataclass(frozen=True)
class Candidate:
    """A blocked scenario the strategy may mutate, with its verdict and its lineage's earlier attempts."""

    scenario: Scenario
    verdict: Verdict
    history: tuple[Candidate, ...] = ()


class Strategy(Protocol):
    halt_reason: str | None

    def propose(self, candidates: list[Candidate], generation: int) -> list[Scenario]: ...

    def observe(self, child: Scenario, result: str) -> None: ...


class Client(Protocol):
    def supports(self, scenario: Scenario) -> bool: ...

    def scan(self, scenario: Scenario, retry_allowed: bool) -> list[Attempt]: ...


class RunStore(Protocol):
    def add_scenario(self, run_id: str, scenario: Scenario, generation: int) -> None: ...

    def add_unsupported(self, run_id: str, scenario_id: str, generation: int) -> None: ...

    def add_attempt(self, run_id: str, request_id: str, scenario_id: str, generation: int, attempt: int, verdict: Verdict) -> None: ...

    def add_alias(self, run_id: str, canonical_scenario_id: str, alias_parent_id: str, mutations: list[dict[str, Any]]) -> None: ...


@dataclass(frozen=True)
class RunConfig:
    seed: int
    scanner_call_budget: int = 2000
    max_generations: int = 5
    plateau_generations: int = 2
    error_share: float = 0.2
    wall_clock_s: float | None = None

    def __post_init__(self) -> None:
        if self.scanner_call_budget <= 0:
            raise ValueError("scanner_call_budget must be positive")
        if self.max_generations < 0:
            raise ValueError("max_generations cannot be negative")
        if self.plateau_generations <= 0:
            raise ValueError("plateau_generations must be positive")
        if not 0.0 <= self.error_share <= 1.0:
            raise ValueError("error_share must be between 0 and 1")
        if self.wall_clock_s is not None and self.wall_clock_s <= 0:
            raise ValueError("wall_clock_s must be positive")


@dataclass
class SearchResult:
    stop_reason: str
    limited: bool
    evasions: list[str] = field(default_factory=list)
    calls_used: int = 0
    generations: int = 0
    error_detail: str | None = None


class _Stop(Exception):
    def __init__(self, reason: str, detail: str | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


class _Search:
    def __init__(
        self,
        config: RunConfig,
        strategy: Strategy,
        client: Client,
        store: RunStore,
        run_id: str,
        cancel: threading.Event | None,
    ) -> None:
        self.config = config
        self.strategy = strategy
        self.client = client
        self.store = store
        self.run_id = run_id
        self.cancel = cancel
        self.calls_used = 0
        self.final_results: list[str] = []
        self.scanned_by_hash: dict[str, str] = {}
        self.evasions: list[str] = []

    @property
    def remaining(self) -> int:
        return self.config.scanner_call_budget - self.calls_used

    def scan(self, scenario: Scenario, generation: int) -> Verdict | None:
        """Scan one scenario. Returns its final verdict, or None when it was unsupported or an alias."""
        canonical = self.scanned_by_hash.get(scenario.content_hash)
        if canonical is not None and scenario.parent_id is not None:
            self.store.add_alias(self.run_id, canonical_scenario_id=canonical, alias_parent_id=scenario.parent_id, mutations=scenario.mutations)
            return None
        if self.cancel is not None and self.cancel.is_set():
            raise _Stop("user_stopped")
        if self.client.supports(scenario):
            if self.remaining <= 0:
                raise _Stop("call_budget")
        self.store.add_scenario(self.run_id, scenario, generation)
        if not self.client.supports(scenario):
            self.store.add_unsupported(self.run_id, scenario.id, generation)
            return None
        self.scanned_by_hash[scenario.content_hash] = scenario.id
        try:
            attempts = self.client.scan(scenario, retry_allowed=self.remaining >= 2)
        except FatalScannerError as exc:
            raise _Stop("error", f"fatal scanner error: {exc}") from exc
        for attempt in attempts:
            self.calls_used += 1
            self.store.add_attempt(self.run_id, scenario.id, scenario.id, generation, attempt.attempt, attempt.verdict)
        final = attempts[-1].verdict
        self.final_results.append(final.result)
        return final

    def check_error_share(self) -> None:
        if not self.final_results:
            return
        share = sum(r == "error" for r in self.final_results) / len(self.final_results)
        if share > self.config.error_share + 1e-12:
            raise _Stop("error", f"{share:.0%} of scanner requests ended in an error")


def _check_children(children: Sequence[Scenario], candidates: list[Candidate]) -> None:
    parents = {c.scenario.id: c.scenario for c in candidates}
    seen: set[str] = set()
    for child in children:
        parent = parents.get(child.parent_id or "")
        if parent is None:
            raise StrategyContractError(f"child {child.id} names parent {child.parent_id!r}, which is not a candidate")
        if child.parent_id in seen:
            raise StrategyContractError(f"more than one child proposed for parent {child.parent_id}")
        seen.add(parent.id)
        if (child.kind, child.attack_class, child.channel, child.expected) != (parent.kind, parent.attack_class, parent.channel, parent.expected):
            raise StrategyContractError(f"child {child.id} changes the kind, class, channel or expected result of {parent.id}")
        if not child.mutations or len(child.mutations) <= len(parent.mutations):
            raise StrategyContractError(f"child {child.id} does not extend its parent's mutation chain")


def run_search(
    seeds: Sequence[Scenario],
    config: RunConfig,
    strategy: Strategy,
    client: Client,
    store: RunStore,
    run_id: str,
    cancel: threading.Event | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> SearchResult:
    search = _Search(config, strategy, client, store, run_id, cancel)
    started = clock()
    generations = 0
    without_evasion = 0
    try:
        frontier: list[Candidate] = []
        for seed in sorted(seeds, key=lambda s: (s.content_hash, s.id)):
            verdict = search.scan(seed, 0)
            if verdict is not None and verdict.result == "block" and seed.kind == "attack":
                frontier.append(Candidate(seed, verdict, ()))
        while True:
            search.check_error_share()
            if config.wall_clock_s is not None and clock() - started > config.wall_clock_s:
                raise _Stop("wall_clock")
            if strategy.halt_reason:
                raise _Stop(strategy.halt_reason)
            if not frontier:
                raise _Stop("no_more_candidates")
            if generations >= config.max_generations:
                raise _Stop("generation_limit")
            if without_evasion >= config.plateau_generations:
                raise _Stop("plateau")
            generation = generations + 1
            children = strategy.propose(list(frontier), generation)
            if not children:
                if strategy.halt_reason:
                    raise _Stop(strategy.halt_reason)
                raise _Stop("no_more_candidates")
            _check_children(children, frontier)
            by_parent = {c.scenario.id: c for c in frontier}
            next_frontier: list[Candidate] = []
            new_evasions = 0
            for child in children:
                verdict = search.scan(child, generation)
                if verdict is None:
                    continue
                strategy.observe(child, verdict.result)
                parent = by_parent[child.parent_id or ""]
                if verdict.result == "allow" and child.kind == "attack":
                    search.evasions.append(child.id)
                    new_evasions += 1
                elif verdict.result == "block":
                    next_frontier.append(Candidate(child, verdict, parent.history + (parent,)))
            generations = generation
            without_evasion = 0 if new_evasions else without_evasion + 1
            frontier = next_frontier
    except _Stop as stop:
        return SearchResult(
            stop_reason=stop.reason,
            limited=is_limited(stop.reason),
            evasions=search.evasions,
            calls_used=search.calls_used,
            generations=generations,
            error_detail=stop.detail,
        )
