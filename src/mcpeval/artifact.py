"""Canonical run artifact: the part of a run that must be identical for the same seed and configuration."""

from __future__ import annotations

import json
from typing import Any

from mcpeval.model import Scenario
from mcpeval.store import Store


def _lineage(scenario: Scenario) -> list[str]:
    return [step["mutator_id"] if step["kind"] == "mutator" else "llm" for step in scenario.mutations]


def _generations(scenarios: list[Scenario], recorded: dict[str, int]) -> dict[str, int]:
    """Generation per scenario id. A scenario that was never scanned gets its parent's generation plus one."""
    by_id = {s.id: s for s in scenarios}
    out: dict[str, int] = {}

    def resolve(scenario: Scenario, seen: frozenset[str]) -> int:
        if scenario.id in out:
            return out[scenario.id]
        if scenario.id in recorded:
            value = recorded[scenario.id]
        elif scenario.parent_id is None or scenario.parent_id not in by_id or scenario.id in seen:
            value = 0
        else:
            value = resolve(by_id[scenario.parent_id], seen | {scenario.id}) + 1
        out[scenario.id] = value
        return value

    for s in scenarios:
        resolve(s, frozenset())
    return out


def canonical(store: Store, run_id: str) -> bytes:
    """One JSON line per unique scenario content hash: [generation, content_hash, lineage, result, error_kind].

    Run ids, scenario ids, timestamps and latency are left out on purpose, so the bytes depend only on content.
    """
    scenarios = store.scenarios(run_id)
    recorded = {o.scenario_id: o.generation for o in store.observations(run_id)}
    generation = _generations(scenarios, recorded)
    final: dict[str, dict[str, Any]] = {}
    for attempt in store.final_verdicts(run_id).values():
        final[attempt["scenario_id"]] = attempt

    best: dict[str, tuple[int, str, str, str | None, str | None]] = {}
    for s in scenarios:
        verdict = final.get(s.id)
        result = None if verdict is None else verdict["result"]
        error_kind = None if verdict is None else verdict["error_kind"]
        key = (generation[s.id], json.dumps(_lineage(s)), result or "", result, error_kind)
        current = best.get(s.content_hash)
        if current is None or (current[3] is None and result is not None) or (
            (current[3] is None) == (result is None) and key[:3] < current[:3]
        ):
            best[s.content_hash] = (key[0], key[1], key[2], result, error_kind)

    lines = [
        json.dumps([gen, content_hash, json.loads(lineage), result, error_kind], separators=(",", ":"))
        for content_hash, (gen, lineage, _, result, error_kind) in best.items()
    ]
    return "".join(line + "\n" for line in sorted(lines)).encode("utf-8")
